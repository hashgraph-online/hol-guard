//! Bounded keyset capture of the exact legacy inventory and cached AIBOM union.
use super::transport::{legacy_request, old_result};
use super::{CAPTURE_BYTES, INVALID};
use crate::guard_store_db::{query_each, query_one, StoreError, StoreResult};
use crate::runner_authority_op::ERR_INVALID;
use rusqlite::Connection;
use serde_json::{json, Map, Value};

pub(super) const AIBOM: &str = "fleet_posture_aibom_items";
const MAX_ROWS: usize = 50_000;
const CHUNK: usize = 4096;
const RAW_CACHE_BYTES: usize = CAPTURE_BYTES;
const ROW_BYTES: usize = 64 * 1024;
const CURSOR_BYTES: usize = 1024;
const RAW_TABLE_BYTES: usize = 4 * 1024 * 1024;
const UNION_FIELDS: [&str; 9] = [
    "harness",
    "artifact_type",
    "artifact_name",
    "config_path",
    "removed_at",
    "present",
    "first_seen_at",
    "source_scope",
    "collection_workspace",
];
const FINAL_FIELDS: [&str; 10] = [
    "removed_at",
    "present",
    "artifact_type",
    "harness",
    "artifact_name",
    "first_seen_at",
    "last_seen_at",
    "config_path",
    "artifact_hash",
    "source_scope",
];
const ALL_COLUMNS: [&str; 18] = [
    "artifact_id",
    "harness",
    "artifact_name",
    "artifact_type",
    "source_scope",
    "config_path",
    "publisher",
    "origin_url",
    "launch_command",
    "transport",
    "first_seen_at",
    "last_seen_at",
    "last_changed_at",
    "last_approved_at",
    "removed_at",
    "present",
    "last_policy_action",
    "artifact_hash",
];
fn project(row: &Value, keys: &[&str]) -> Value {
    Value::Object(Map::from_iter(keys.iter().filter_map(|key| {
        row.get(*key)
            .map(|value| ((*key).to_owned(), value.clone()))
    })))
}

pub(super) fn chunks(rows: &[Value]) -> Value {
    Value::Array(
        rows.chunks(CHUNK)
            .map(|rows| Value::Array(rows.to_vec()))
            .collect(),
    )
}

fn canonical_cost(row: &Value) -> Option<usize> {
    let mut bytes = Vec::new();
    guard_contracts::write_canonical_json_with_limit(row, &mut bytes, CAPTURE_BYTES, ERR_INVALID)
        .ok()?;
    Some(bytes.len().saturating_add(1))
}

fn conventional_row(row: &Value) -> bool {
    row.as_object().is_some_and(|fields| {
        fields.iter().all(|(key, value)| {
            if key == "present" {
                value.is_null()
                    || value.is_boolean()
                    || value.as_i64().is_some()
                    || value.is_string()
            } else {
                value.is_null() || value.is_string()
            }
        })
    })
}

fn charge(cost: &mut usize, row: &Value) -> bool {
    let Some(bytes) = canonical_cost(row) else {
        return false;
    };
    *cost = cost.saturating_add(bytes);
    *cost <= CAPTURE_BYTES
}

pub(super) fn read_table(
    connection: &Connection,
    cost: &mut usize,
) -> StoreResult<Option<Vec<Value>>> {
    // Bound keys BEFORE sorting. The old table may have no order index; never
    // materialize a whole-raw-row temp sort or copy huge ignored columns.
    let count = query_one(
        connection,
        "select count(*) as n from (select 1 from artifact_inventory limit ?)",
        &[Value::from(MAX_ROWS + 1)],
    )?
    .and_then(|r| r.get("n").and_then(Value::as_u64));
    if count.unwrap_or(u64::MAX) > MAX_ROWS as u64 {
        return Ok(None);
    }
    let check = ["harness", "artifact_name", "artifact_id"].iter()
        .map(|key| format!("typeof({key}) != 'text' or length(cast({key} as blob)) not between 1 and {CURSOR_BYTES}"))
        .collect::<Vec<_>>().join(" or ");
    if query_one(
        connection,
        &format!("select 1 as bad from artifact_inventory where {check} limit 1"),
        &[],
    )?
    .is_some()
    {
        return Ok(None);
    }
    // The sort contains only small cursor keys, with an aggregate preflight
    // bound. Do not sort tens of thousands of individually max-size strings.
    let cursor_sum = query_one(connection, "select coalesce(sum(length(cast(harness as blob)) + length(cast(artifact_name as blob)) + length(cast(artifact_id as blob))),0) as bytes from artifact_inventory", &[])?
        .and_then(|r| r.get("bytes").and_then(Value::as_u64));
    if cursor_sum.unwrap_or(u64::MAX) > CAPTURE_BYTES as u64 {
        return Ok(None);
    }
    let sizes = ALL_COLUMNS
        .iter()
        .map(|key| format!("coalesce(length(cast({key} as blob)),0)"))
        .collect::<Vec<_>>()
        .join(" + ");
    let bounded = ALL_COLUMNS
        .iter()
        .map(|key| format!("case when bytes <= {ROW_BYTES} then {key} end as {key}"))
        .collect::<Vec<_>>()
        .join(", ");
    let row_sql = format!(
        "select bytes, {bounded} from (select {}, ({sizes}) as bytes from artifact_inventory where artifact_id = ? and harness = ?)",
        ALL_COLUMNS.join(", ")
    );
    let mut rows = Vec::new();
    let mut raw_bytes = 0_usize;
    let mut cursor: Option<(String, String, String)> = None;
    loop {
        let params = if let Some((harness, name, id)) = cursor.as_ref() {
            vec![
                Value::from(harness.as_str()),
                Value::from(harness.as_str()),
                Value::from(name.as_str()),
                Value::from(harness.as_str()),
                Value::from(name.as_str()),
                Value::from(id.as_str()),
            ]
        } else {
            vec![]
        };
        let where_clause = if cursor.is_some() {
            " where (harness > ? or (harness = ? and artifact_name > ?) or (harness = ? and artifact_name = ? and artifact_id > ?))"
        } else {
            ""
        };
        let sql = format!(
            "select harness, artifact_name, artifact_id from artifact_inventory{where_clause} order by harness asc, artifact_name asc, artifact_id asc limit {CHUNK}"
        );
        let mut keys = Vec::new();
        let mut unsupported = false;
        let result = query_each(connection, &sql, &params, |row| {
            let [Some(h), Some(n), Some(i)] = ["harness", "artifact_name", "artifact_id"]
                .map(|k| row.get(k).and_then(Value::as_str).map(str::to_owned))
            else {
                unsupported = true;
                return Ok(false);
            };
            let key = (h, n, i);
            if cursor.as_ref().is_some_and(|p| p >= &key) || keys.last().is_some_and(|p| p >= &key)
            {
                unsupported = true;
                return Ok(false);
            }
            keys.push(key);
            Ok(true)
        });
        match result {
            Err(StoreError::Invalid("native_guard_store_cell_invalid")) => return Ok(None),
            Err(other) => return Err(other),
            Ok(()) if unsupported => return Ok(None),
            Ok(()) => {}
        }
        if keys.is_empty() {
            break;
        }
        let page_len = keys.len();
        for (harness, name, id) in keys {
            // The actual primary key is (artifact_id,harness). CASE bounds
            // every cell before row decoder allocation, including unused metadata.
            let row = match query_one(
                connection,
                &row_sql,
                &[Value::from(id.as_str()), Value::from(harness.as_str())],
            ) {
                Ok(Some(row)) => row,
                Ok(None) => return Err(INVALID),
                Err(StoreError::Invalid("native_guard_store_cell_invalid")) => return Ok(None),
                Err(other) => return Err(other),
            };
            let bytes = row
                .get("bytes")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(usize::MAX);
            raw_bytes = raw_bytes.saturating_add(bytes);
            if rows.len() >= MAX_ROWS
                || bytes > ROW_BYTES
                || raw_bytes > RAW_TABLE_BYTES
                || row.get("present").and_then(Value::as_i64).is_none()
                || row.get("artifact_name").and_then(Value::as_str) != Some(name.as_str())
                || ALL_COLUMNS
                    .iter()
                    .filter(|k| **k != "present")
                    .any(|k| !row.get(*k).is_some_and(|v| v.is_string() || v.is_null()))
            {
                return Ok(None);
            }
            let full = crate::guard_store_inventory::inventory_payload(&row)?;
            // Legacy page <=1MiB + cursor overhead; single row <2MiB minus 64KiB.
            // This narrower domain is an explicit legacy selection, not user-visible cap.
            if serde_json::to_vec(&full).map_or(true, |b| b.len() > ROW_BYTES * 4) {
                return Ok(None);
            }
            let mut combined = Map::new();
            for key in UNION_FIELDS.into_iter().chain(FINAL_FIELDS) {
                if let Some(value) = full.get(key) {
                    combined.insert(key.to_owned(), value.clone());
                }
            }
            let row = Value::Object(combined);
            if !charge(cost, &row) {
                return Ok(None);
            }
            rows.push(row);
            cursor = Some((harness, name, id));
        }
        if page_len < CHUNK {
            break;
        }
    }
    Ok(Some(rows))
}

fn read_cache(connection: &Connection, cost: &mut usize) -> StoreResult<Option<Vec<Value>>> {
    let sql = "select case when length(cast(payload_json as blob)) <= ? then payload_json end as payload \
               from sync_state where state_key = ?";
    let row = match query_one(
        connection,
        sql,
        &[Value::from(RAW_CACHE_BYTES), Value::from(AIBOM)],
    ) {
        Ok(row) => row,
        Err(StoreError::Invalid("native_guard_store_cell_invalid")) => return Ok(None),
        Err(other) => return Err(other),
    };
    let Some(row) = row else {
        return Ok(Some(Vec::new()));
    };
    let Some(text) = row.get("payload").and_then(Value::as_str) else {
        return Ok(None);
    };
    // The previous Python JSON parser accepts cases Rust cannot represent.
    // Refuse native selection conservatively for nonstandard cached data.
    let Ok(value) = crate::strict_json::parse_with_collection_limit(text.as_bytes(), MAX_ROWS)
    else {
        return Ok(None);
    };
    let Some(rows) = value.get("rows").and_then(Value::as_array) else {
        return Ok(Some(Vec::new()));
    };
    let mut out = Vec::new();
    for row in rows.iter().filter(|row| row.is_object()) {
        if out.len() == MAX_ROWS {
            return Ok(None);
        }
        let mut combined = Map::new();
        for key in UNION_FIELDS.into_iter().chain(FINAL_FIELDS) {
            if let Some(value) = row.get(key) {
                combined.insert(key.to_owned(), value.clone());
            }
        }
        let row = Value::Object(combined);
        if !conventional_row(&row) || !charge(cost, &row) {
            return Ok(None);
        }
        // Integers in present from older cache use only conventional 0/1.
        if row
            .get("present")
            .is_some_and(|v| v.is_number() && !matches!(v.as_i64(), Some(0 | 1)))
        {
            return Ok(None);
        }
        out.push(row);
    }
    Ok(Some(out))
}

pub(super) fn collect(connection: &Connection, home: &str) -> StoreResult<Option<Vec<Value>>> {
    let mut bytes = 0;
    let Some(mut table) = read_table(connection, &mut bytes)? else {
        return Ok(None);
    };
    #[cfg(test)]
    super::tests::run_after_table_read();
    let Some(stored) = read_cache(connection, &mut bytes)? else {
        return Ok(None);
    };
    if !stored.is_empty() {
        let table_union = table
            .iter()
            .map(|row| project(row, &UNION_FIELDS))
            .collect::<Vec<_>>();
        let stored_union = stored
            .iter()
            .map(|row| project(row, &UNION_FIELDS))
            .collect::<Vec<_>>();
        let args =
            json!({"op": "union", "table": chunks(&table_union), "stored": chunks(&stored_union)});
        let Ok(request) = legacy_request(
            home,
            "00000000000000000000000000000000",
            "fleet_aibom_rows",
            args,
        ) else {
            return Ok(None);
        };
        let Ok(result) = old_result(&request) else {
            return Ok(None);
        };
        let indices = result
            .get("kept")
            .and_then(Value::as_array)
            .ok_or(INVALID)?;
        let mut previous = None;
        for index in indices {
            let index = index
                .as_u64()
                .and_then(|i| usize::try_from(i).ok())
                .ok_or(INVALID)?;
            if previous.is_some_and(|p| p >= index) {
                return Err(INVALID);
            }
            previous = Some(index);
            table.push(stored.get(index).ok_or(INVALID)?.clone());
        }
    }
    // Final old request can be over its limit even for an otherwise valid
    // union; select the unchanged legacy path BEFORE probes on large inputs.
    if table.len() > MAX_ROWS {
        return Ok(None);
    }
    let projected: Vec<Value> = table
        .iter()
        .map(|row| project(row, &FINAL_FIELDS))
        .collect();
    Ok(Some(projected))
}
