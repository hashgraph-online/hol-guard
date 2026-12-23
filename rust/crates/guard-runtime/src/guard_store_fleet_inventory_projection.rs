//! Read-only fleet inventory collection; the store dispatcher owns the snapshot.

use rusqlite::Connection;
use serde_json::{Map, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{query_each, query_one, StoreError, StoreResult};
use crate::guard_store_inventory::cell_text;

pub(super) const METHOD: &str = "fleet_posture_build_from_store";
const INVALID: StoreError = StoreError::Invalid("native_fleet_inventory_projection_unavailable");
const MAX_ROWS: usize = 50_000;
const MAX_STORED_BYTES: usize = 16 * 1024 * 1024;
const MAX_PROJECTED_BYTES: usize = 4 * 1024 * 1024;
const AIBOM: &str = "fleet_posture_aibom_items";
const KEYS: [&str; 10] = [
    "removed_at", "present", "artifact_type", "harness", "artifact_name",
    "first_seen_at", "last_seen_at", "config_path", "artifact_hash", "source_scope",
];

fn table_rows(connection: &Connection) -> StoreResult<Vec<Value>> {
    // Limit each decoded SQL row as well as the aggregate; NULL means
    // unreadable/oversized, never an empty or complete inventory.
    let sizes = KEYS
        .iter()
        .map(|key| format!("coalesce(length(cast({key} as blob)),0)"))
        .collect::<Vec<_>>()
        .join(" + ");
    let values = KEYS
        .iter()
        .map(|key| format!("case when bytes <= {MAX_PROJECTED_BYTES} then {key} end as {key}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "select bytes, {values} from (select artifact_id, {}, ({sizes}) as bytes from artifact_inventory)          order by harness asc, artifact_name asc, artifact_id asc limit {}",
        KEYS.join(", "), MAX_ROWS + 1,
    );
    let mut rows = Vec::new();
    let mut bytes = 0_usize;
    query_each(connection, &sql, &[], |row| {
        if rows.len() == MAX_ROWS
            || row.get("bytes").and_then(Value::as_u64).unwrap_or(u64::MAX) > MAX_PROJECTED_BYTES as u64
        {
            return Err(INVALID);
        }
        let projected = Value::Object(Map::from_iter(KEYS.iter().map(|key| {
            let value = match *key {
                "present" => Value::Bool(row.get(*key).and_then(Value::as_i64).unwrap_or(0) != 0),
                "removed_at" => row.get(*key).cloned().unwrap_or(Value::Null),
                _ => cell_text(&row, key),
            };
            ((*key).to_owned(), value)
        })));
        bytes = bytes.saturating_add(
            serde_json::to_vec(&projected).map_err(|_| INVALID)?.len().saturating_add(1),
        );
        if bytes > MAX_PROJECTED_BYTES {
            return Err(INVALID);
        }
        rows.push(projected);
        Ok(true)
    })?;
    Ok(rows)
}

fn stored_rows(connection: &Connection) -> StoreResult<Vec<Value>> {
    let sql = "select case when length(cast(payload_json as blob)) <= ? then payload_json end as payload                from sync_state where state_key = ?";
    let Some(row) = query_one(connection, sql, &[Value::from(MAX_STORED_BYTES), Value::from(AIBOM)])? else {
        return Ok(Vec::new());
    };
    let text = row.get("payload").and_then(Value::as_str).ok_or(INVALID)?;
    let value: Value = serde_json::from_str(text).map_err(|_| INVALID)?;
    let Some(rows) = value.get("rows").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut projected = Vec::new();
    let mut bytes = 0_usize;
    for row in rows.iter().filter_map(Value::as_object) {
        if projected.len() == MAX_ROWS {
            return Err(INVALID);
        }
        let row = Value::Object(Map::from_iter(KEYS.iter().filter_map(|key| {
            row.get(*key).map(|value| ((*key).to_owned(), value.clone()))
        })));
        bytes = bytes.saturating_add(serde_json::to_vec(&row).map_err(|_| INVALID)?.len().saturating_add(1));
        if bytes > MAX_PROJECTED_BYTES {
            return Err(INVALID);
        }
        projected.push(row);
    }
    Ok(projected)
}

pub(super) fn build(connection: &Connection, args: &Args) -> StoreResult<Value> {
    // Only the local store can supply these rows.
    if args.0.contains_key("rows") {
        return Err(INVALID);
    }
    crate::fleet_posture_inventory::build_from_store(args.0.clone(), table_rows(connection)?, stored_rows(connection)?)
        .map_err(|_| INVALID)
}

#[cfg(test)]
#[path = "guard_store_fleet_inventory_projection_tests.rs"]
mod tests;
