//! Cloud advisory cache: the `publisher_cache` writes from a sync and the
//! newest-first reads behind the advisory CLI, product view and projection.

use guard_runtime_pyjson::{
    escaped_code_points, parse_escaping_lone_surrogates, read_string_fields, PyVal,
};
use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::guard_store_args::Args;
use crate::guard_store_db::{exec, query_all, query_each, StoreError, StoreResult};
use crate::guard_store_json::{dumps_sorted, py_strip};

pub(crate) const CLI_READ_FEATURE: &str = "guard-store-advisory-cli-read-v4";

const INVALID_PAYLOAD: StoreError = StoreError::Invalid("native_advisory_payload_invalid");
const INVALID_ARGS: StoreError = StoreError::Invalid("native_guard_store_args_invalid");

/// The advisory's stripped `id`, or a digest of its canonical JSON.
fn cache_key(advisory: &Value) -> StoreResult<String> {
    if let Some(id) = advisory.get("id").and_then(Value::as_str) {
        let id = py_strip(id);
        if !id.is_empty() {
            return Ok(id.to_owned());
        }
    }
    let canonical = dumps_sorted(advisory).ok_or(INVALID_PAYLOAD)?;
    Ok(format!(
        "anonymous:{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    ))
}

/// Upsert every payload (the caller's `json.dumps` text, stored verbatim)
/// under its cache key and return how many were written.
pub(crate) fn cache(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let now = args.str("now")?;
    let payloads = args.strings("payloads")?.ok_or(INVALID_ARGS)?;
    for payload in &payloads {
        let advisory: Value = serde_json::from_str(payload).map_err(|_| INVALID_PAYLOAD)?;
        exec(
            connection,
            "insert into publisher_cache (publisher_key, payload_json, updated_at) values (?, ?, ?) \
             on conflict(publisher_key) do update set \
             payload_json = excluded.payload_json, updated_at = excluded.updated_at",
            &[
                Value::from(cache_key(&advisory)?),
                Value::from(*payload),
                Value::from(now),
            ],
        )?;
    }
    Ok(Value::from(payloads.len()))
}

/// Serialized row bytes one `list` reply carries before it stops early, well
/// under the resident's reply frame limit.
const LIST_REPLY_BUDGET: usize = 1024 * 1024;

fn page_query(args: &Args) -> StoreResult<(String, Vec<Value>)> {
    let limit = match args.raw("limit") {
        None => -1,
        Some(_) => args.int("limit")?,
    };
    let (filter, mut params) = match args.raw("after") {
        None | Some(Value::Null) => ("", Vec::new()),
        Some(after) => {
            let updated_at = after
                .get("updated_at")
                .and_then(Value::as_str)
                .ok_or(INVALID_ARGS)?;
            let rowid = after
                .get("rowid")
                .and_then(Value::as_i64)
                .ok_or(INVALID_ARGS)?;
            (
                "where updated_at < ? or (updated_at = ? and rowid > ?) ",
                vec![
                    Value::from(updated_at),
                    Value::from(updated_at),
                    Value::from(rowid),
                ],
            )
        }
    };
    params.push(Value::from(limit));
    Ok((
        format!(
            "select rowid, publisher_key, payload_json, updated_at from publisher_cache \
             {filter}order by updated_at desc, rowid asc limit ?"
        ),
        params,
    ))
}

/// One page of cached rows newest first (ties in insertion order, as the
/// Python store returned them): at most `limit` (unbounded when it is null or
/// negative), starting after the `after` cursor when given. The payload text
/// is returned as stored so the caller decodes it exactly as before. A page
/// that would pass the reply budget stops early (always keeping its first row),
/// sets `more` and returns the `next` cursor to continue from. The cursor is a
/// position in a total order, so rows a sync rewrites between pages cannot make
/// a later page repeat rows.
pub(crate) fn list(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let (sql, params) = page_query(args)?;
    let rows = query_all(connection, &sql, &params)?;
    let mut page = Vec::with_capacity(rows.len());
    let mut used = 0;
    let mut next = Value::Null;
    for mut row in rows {
        let rowid = row.remove("rowid").unwrap_or(Value::Null);
        let cursor = json!({"updated_at": row["updated_at"], "rowid": rowid});
        let row = Value::Object(row);
        used += serde_json::to_string(&row).map_or(0, |text| text.len());
        if used > LIST_REPLY_BUDGET && !page.is_empty() {
            return Ok(json!({"rows": page, "more": true, "next": next}));
        }
        page.push(row);
        next = cursor;
    }
    Ok(json!({"rows": page, "more": false, "next": Value::Null}))
}

// The CLI only allocates one page and one look-ahead row on the Rust side.
// SQLite may still scan/sort the unindexed cache to produce that ordered page.
pub(crate) fn cli_raw_page(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let (sql, params) = page_query(args)?;
    let mut page = Vec::new();
    let mut used = 0;
    let mut next = Value::Null;
    let mut more = false;
    query_each(connection, &sql, &params, |mut row| {
        let rowid = row.remove("rowid").unwrap_or(Value::Null);
        let cursor = json!({"updated_at": row["updated_at"], "rowid": rowid});
        let row = Value::Object(row);
        used += serde_json::to_string(&row).map_or(0, |text| text.len());
        if used > LIST_REPLY_BUDGET && !page.is_empty() {
            more = true;
            return Ok(false);
        }
        page.push(row);
        next = cursor;
        Ok(true)
    })?;
    Ok(json!({"rows": page, "more": more, "next": if more { next } else { Value::Null }}))
}

// Same names and numeric ordering as Python's SEVERITY_RANK.
const CLI_SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

fn severity_rank(value: &str) -> Option<usize> {
    CLI_SEVERITIES
        .iter()
        .position(|item| value.eq_ignore_ascii_case(item))
}

/// Produce one public list/lookup page from exactly the rows the raw cache would return.
/// Carry only selected rows. Each is a compact [key, timestamp, raw JSON] tuple,
/// avoiding additional escaping and leaving room for the page’s scan count.
pub(crate) fn cli_page(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let advisory_id = args
        .opt_str("advisory_id_json")?
        .map(|text| match parse_escaping_lone_surrogates(text) {
            Ok(PyVal::Str(id)) => Ok(id),
            _ => Err(INVALID_ARGS),
        })
        .transpose()?;
    let max_int_digits = usize::try_from(args.int("max_int_digits")?).map_err(|_| INVALID_ARGS)?;
    let validate_depth = usize::try_from(args.int("validate_depth")?).map_err(|_| INVALID_ARGS)?;
    let min_rank = args.opt_str("min_severity")?.and_then(severity_rank);
    let raw = cli_raw_page(connection, args)?;
    let rows = raw["rows"].as_array().ok_or(INVALID_PAYLOAD)?;
    let mut items = Vec::new();
    let mut found_lookup = false;
    for row in rows {
        let payload = row["payload_json"].as_str().ok_or(INVALID_PAYLOAD)?;
        let parsed =
            match read_string_fields(payload, ["advisory_id", "id", "severity"], max_int_digits) {
                Ok(parsed) => parsed,
                // Preserve the original decoding error without printing partial results.
                Err(_) => return Ok(json!({"invalid_payload": payload})),
            };
        let selected = parsed.values.is_some_and(|[alias, id, severity]| {
            if let Some(requested) = advisory_id.as_deref() {
                !found_lookup
                    && [alias, id]
                        .into_iter()
                        .flatten()
                        .any(|value| escaped_code_points(&value).eq(escaped_code_points(requested)))
            } else {
                min_rank.is_none_or(|rank| {
                    severity
                        .as_deref()
                        .and_then(severity_rank)
                        .is_some_and(|actual| actual >= rank)
                })
            }
        });
        if !selected {
            if parsed.depth >= validate_depth {
                // Native still owns selection. In a deep discarded row the
                // caller must verify its own live decoder recursion budget.
                items.push(json!([payload]));
            }
            continue;
        }
        found_lookup |= advisory_id.is_some();
        // SQLite rowid tables permit NULL in a TEXT PRIMARY KEY. Match the
        // old read's str(None) before the CLI overlays the payload fields.
        let publisher_key = match &row["publisher_key"] {
            Value::Null => "None",
            Value::String(key) => key.as_str(),
            _ => return Err(INVALID_PAYLOAD),
        };
        let updated_at = row["updated_at"].as_str().ok_or(INVALID_PAYLOAD)?;
        items.push(json!([publisher_key, updated_at, payload]));
    }
    Ok(json!({
        "items": items,
        "scanned": rows.len(),
        "more": raw["more"],
        "next": raw["next"],
    }))
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn database() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(
            "create table publisher_cache (publisher_key text primary key, payload_json text, updated_at text);",
        ).unwrap();
        connection
    }

    fn seed(db: &Connection, key: &str, payload: &str, time: &str) {
        db.execute(
            "insert into publisher_cache values (?, ?, ?)",
            [key, payload, time],
        )
        .unwrap();
    }

    fn page(db: &Connection, mut args: Value) -> Value {
        args.as_object_mut()
            .unwrap()
            .entry("max_int_digits")
            .or_insert(json!(4300));
        args.as_object_mut()
            .unwrap()
            .entry("validate_depth")
            .or_insert(json!(128));
        cli_page(db, &Args(args.as_object().unwrap())).unwrap()
    }

    #[test]
    fn discarded_advisories_still_obey_the_callers_integer_limit() {
        let db = database();
        let digits = "7".repeat(700);
        let payload = format!(r#"{{"id":"discarded","severity":"low","value":-{digits}}}"#);
        seed(&db, "discarded", &payload, "a");
        for (selector, value) in [
            ("min_severity", "high"),
            ("advisory_id_json", r#""absent""#),
        ] {
            let mut args = json!({"max_int_digits": 640});
            args[selector] = json!(value);
            assert_eq!(page(&db, args.clone()), json!({"invalid_payload": payload}));
            for limit in [0, 700, 4300] {
                args["max_int_digits"] = json!(limit);
                assert_eq!(page(&db, args.clone())["items"], json!([]));
            }
        }
    }

    #[test]
    fn deep_legacy_rows_keep_native_selection_and_decoder_validation_separate() {
        let db = database();
        let deep = format!(
            r#"{{"id":"deep","severity":"low","sample":{}null{}}}"#,
            "[".repeat(905),
            "]".repeat(905)
        );
        let selected = r#"{"id":"selected","severity":"high"}"#;
        seed(&db, "selected", selected, "z");
        seed(&db, "deep", &deep, "a");
        let listing = page(&db, json!({"min_severity":"high"}));
        assert_eq!(
            listing["items"],
            json!([["selected", "z", selected], [&deep]])
        );
        let explain = page(&db, json!({"advisory_id_json":r#""deep""#}));
        assert_eq!(explain["items"], json!([["deep", "a", deep]]));
    }

    #[test]
    fn public_pages_accept_legacy_rows_with_a_null_primary_key() {
        let db = database();
        let legacy = r#"{"id":"sample-null-key","severity":"high"}"#;
        db.execute(
            "insert into publisher_cache values (null, ?, ?)",
            [legacy, "z"],
        )
        .unwrap();
        seed(&db, "older", r#"{"id":"older","severity":"low"}"#, "a");
        let expected = json!([["None", "z", legacy]]);
        let listing = page(&db, json!({"limit": 100, "min_severity": "high"}));
        assert_eq!(listing["scanned"], 2);
        assert_eq!(listing["items"], expected);
        let explanation = page(&db, json!({"advisory_id_json": r#""sample-null-key""#}));
        assert_eq!(explanation["items"], expected);
    }

    #[test]
    fn public_pages_preserve_filter_after_limit_aliases_and_original_spelling() {
        let db = database();
        seed(
            &db,
            "first",
            r#"{"severity":"HIGH","id":"primary","advisory_id":"shared","cache_key":"from payload","title":"first"}"#,
            "z",
        );
        seed(
            &db,
            "second",
            r#"{"severity":"low","id":"shared","title":"second"}"#,
            "z",
        );
        seed(&db, "scalar", "[]", "z");
        seed(
            &db,
            "old",
            r#"{"severity":"critical","title":"older"}"#,
            "a",
        );
        let newest = page(&db, json!({"limit": 3, "min_severity": "high"}));
        assert_eq!(newest["scanned"], 3);
        let rows = newest["items"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let actual = &rows[0];
        assert_eq!(actual[0], "first");
        assert_eq!(actual[1], "z");
        let payload: Value = serde_json::from_str(actual[2].as_str().unwrap()).unwrap();
        assert_eq!(payload["cache_key"], "from payload");
        assert_eq!(payload["title"], "first");

        for id in ["primary", "shared"] {
            let result = page(
                &db,
                json!({"limit": null, "advisory_id_json": json!(id).to_string()}),
            );
            assert_eq!(result["scanned"], 4);
            assert_eq!(result["items"], json!([actual]));
        }
        assert_eq!(
            page(&db, json!({"advisory_id_json":r#""absent""#}))["items"],
            json!([])
        );
        seed(&db, "empty", "{  }", "b");
        let empty = page(
            &db,
            json!({"limit": 1, "after":{"updated_at":"z","rowid":3}}),
        );
        assert_eq!(empty["items"][0], json!(["empty", "b", "{  }"]));
    }

    #[test]
    fn older_cache_json_keeps_nonfinite_numbers_and_distinct_surrogate_ids() {
        let db = database();
        let legacy = r#"{"id":"legacy-\uD800","counter":NaN}"#;
        seed(&db, "legacy", legacy, "z");
        let different = page(&db, json!({"advisory_id_json": r#""legacy-\uD801""#}));
        assert_eq!(different["items"], json!([]));
        let same = page(&db, json!({"advisory_id_json": r#""legacy-\uD800""#}));
        assert_eq!(same["items"][0][2], legacy);
    }

    #[test]
    fn selected_wire_rows_reuse_the_raw_budget_with_escaped_metadata() {
        let db = database();
        let key = "quoted \"example\" and \\ path";
        let payload = json!({"id": key, "title": "sample"}).to_string();
        seed(&db, key, &payload, "z");
        seed(&db, "other", r#"{"id":"other"}"#, "a");
        let parameters = json!({"limit":1});
        let args = Args(parameters.as_object().unwrap());
        let raw = list(&db, &args).unwrap();
        let selected = page(&db, parameters);
        assert_eq!(selected["items"][0], json!([key, "z", payload]));
        assert!(
            serde_json::to_vec(&selected).unwrap().len() < serde_json::to_vec(&raw).unwrap().len()
        );
        let next = page(&db, json!({"after":{"updated_at":"z","rowid":1}}));
        assert_eq!(next["items"][0][0], "other");
    }

    #[test]
    fn streaming_cli_keeps_raw_limits_and_cursors_to_empty_termination() {
        let db = database();
        let large = json!({"body":"x".repeat(610_000)}).to_string();
        for index in 0..12 {
            seed(
                &db,
                &index.to_string(),
                &large,
                if index < 6 { "z" } else { "a" },
            );
        }
        let mut next = Value::Null;
        for index in 0..12 {
            let parameters = json!({"limit":null, "after":next});
            let args = Args(parameters.as_object().unwrap());
            let raw = list(&db, &args).unwrap();
            let limited = cli_raw_page(&db, &args).unwrap();
            assert_eq!(limited, raw);
            assert_eq!(limited["rows"].as_array().unwrap().len(), 1);
            assert_eq!(limited["more"], index < 11);
            if index != 11 {
                next = limited["next"].clone();
            }
        }
        let parameters =
            json!({"advisory_id_json":r#""absent""#,"after":{"updated_at":"a","rowid":12}});
        let empty = page(&db, parameters);
        assert_eq!(
            empty,
            json!({"items": [], "scanned": 0, "more": false, "next": null})
        );
    }

    #[test]
    fn later_corruption_is_not_hidden_by_a_prior_match_or_filter() {
        let db = database();
        let large = json!({"id":"target","body":"x".repeat(700_000)}).to_string();
        seed(&db, "target", &large, "z");
        seed(&db, "other", &large.replace("target", "other"), "a");
        seed(&db, "invalid", "{not valid json", "0");
        let first = page(&db, json!({"advisory_id_json":r#""target""#}));
        assert_eq!(first["more"], true);
        assert_eq!(first["scanned"], 1);
        assert_eq!(first["items"].as_array().unwrap().len(), 1);
        let later = page(
            &db,
            json!({"advisory_id_json":r#""target""#,"after": first["next"]}),
        );
        assert_eq!(later, json!({"invalid_payload":"{not valid json"}));
    }
}
