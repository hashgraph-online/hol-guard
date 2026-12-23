//! Bounded, read-only replay plan for local CLI discovery from approval history.
//! It never parses or launches a command, records an observation, or grants
//! authority. The host retains its existing identity and retention handling.

use std::collections::HashMap;

use rusqlite::Connection;
use serde_json::{json, Value};

use crate::aibom_paths::py_path;
use crate::guard_store_approval_page_reads::ORDER;
use crate::guard_store_approval_reads::PAGE_BYTES;
use crate::guard_store_args::Args;
use crate::guard_store_db::{query_all, query_one, StoreError, StoreResult};
use crate::guard_store_json::py_strip;
use crate::guard_store_local_cli::parse_utc;

pub(crate) const FEATURE: &str = "guard-store-local-cli-history-replay-v1";
pub(crate) const METHOD: &str = "local_cli_history_replay_plan";
const MAX_REQUESTS: i64 = 500;
const MAX_COMMANDS: usize = 100;
const MAX_COMMAND_CHARS: usize = 4096;
const MAX_READ_BYTES: i64 = 4 * 1024 * 1024;

fn compatibility() -> Value {
    json!({"compatibility_required": true, "commands": []})
}

pub(crate) fn plan(connection: &Connection, args: &Args<'_>) -> StoreResult<Value> {
    let include_times = args.flag("include_times")?;
    // Both queries run inside the store's snapshot. Count the exact selected
    // rows before copying any text; do not truncate a possibly valid command
    // or workspace (whitespace may be significant to the legacy plan).
    let width = query_one(
        connection,
        &format!(
            "select coalesce(sum(width),0) as width from (
             select coalesce(length(cast(raw_command_text as blob)),0) +
                    coalesce(length(cast(workspace as blob)),0) +
                    coalesce(length(cast(last_seen_at as blob)),0) +
                    coalesce(length(cast(created_at as blob)),0) as width
             from approval_requests {ORDER} limit {MAX_REQUESTS})"
        ),
        &[],
    )?
    .and_then(|row| row.get("width").and_then(Value::as_i64))
    .ok_or(StoreError::Invalid(
        "native_guard_store_local_cli_history_invalid",
    ))?;
    if !(0..MAX_READ_BYTES).contains(&width) {
        return Ok(compatibility());
    }
    let rows = query_all(
        connection,
        &format!(
            "select raw_command_text, workspace, last_seen_at, created_at
             from approval_requests {ORDER} limit {MAX_REQUESTS}"
        ),
        &[],
    )?;
    let mut ordered: Vec<(&str, &str)> = Vec::new();
    let mut latest: HashMap<(&str, &str), (i64, &str)> = HashMap::new();
    for row in &rows {
        let (Some(command), Some(workspace)) = (
            row.get("raw_command_text").and_then(Value::as_str),
            row.get("workspace").and_then(Value::as_str),
        ) else {
            continue;
        };
        let command = py_strip(command);
        if command.is_empty()
            || command.chars().count() > MAX_COMMAND_CHARS
            || command.starts_with("tool:")
        {
            continue;
        }
        // Python's latest-time index canonicalizes with Path while its
        // insertion-order dedupe uses the raw spelling. Rather than guess
        // how aliases compare on a platform, retain that exact legacy path
        // for noncanonical spellings. The caller checks pathlib too.
        if py_path(workspace).to_str() != Some(workspace) {
            return Ok(compatibility());
        }
        let key = (command, workspace);
        if ordered.len() < MAX_COMMANDS && !ordered.contains(&key) {
            ordered.push(key);
        }
        if !include_times {
            continue;
        }
        let last = match row.get("last_seen_at") {
            Some(Value::String(stamp)) if !stamp.is_empty() => Some(stamp.as_str()),
            Some(Value::String(_)) | None | Some(Value::Null) => None,
            _ => return Ok(compatibility()),
        };
        let stamp = match last {
            Some(stamp) => stamp,
            None => match row.get("created_at").and_then(Value::as_str) {
                Some(stamp) => stamp,
                // The legacy approval DTO stringifies unusual created_at
                // cells; leave that representation to its existing owner.
                None => return Ok(compatibility()),
            },
        };
        let Some(instant) = parse_utc(&Value::from(stamp)) else {
            continue;
        };
        if latest
            .get(&key)
            .is_none_or(|(current, _)| instant > *current)
        {
            latest.insert(key, (instant, stamp));
        }
    }
    let commands = ordered
        .iter()
        .map(|(command, workspace)| {
            json!([
                command,
                workspace,
                latest.get(&(*command, *workspace)).map(|(_, stamp)| *stamp)
            ])
        })
        .collect::<Vec<_>>();
    let reply = json!({"compatibility_required": false, "commands": commands});
    if serde_json::to_vec(&reply)
        .map_err(|_| StoreError::Invalid("native_guard_store_local_cli_history_invalid"))?
        .len()
        >= PAGE_BYTES
    {
        return Ok(compatibility());
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "create table approval_requests (
               request_id text primary key, raw_command_text text,
               workspace text, last_seen_at text, created_at text
             )",
        )
        .unwrap();
        conn
    }

    fn add(
        conn: &Connection,
        id: &str,
        command: &str,
        workspace: &str,
        last: Option<&str>,
        created: &str,
    ) {
        conn.execute(
            "insert into approval_requests values (?1,?2,?3,?4,?5)",
            rusqlite::params![id, command, workspace, last, created],
        )
        .unwrap();
    }

    fn workspace() -> &'static str {
        if cfg!(windows) {
            r"C:\w"
        } else {
            "/w"
        }
    }

    fn call(conn: &Connection, include_times: bool) -> Value {
        let args = json!({"include_times": include_times});
        plan(conn, &Args(args.as_object().unwrap())).unwrap()
    }

    #[test]
    fn exact_queue_order_and_latest_utc_time_keep_first_tie() {
        let conn = setup();
        let w = workspace();
        add(
            &conn,
            "z",
            "\u{2003}custom read ",
            w,
            Some("2026-01-01T01:00:00+02:00"),
            "bad",
        );
        add(
            &conn,
            "y",
            "tool:provider",
            w,
            Some("2026-01-01T00:30:00Z"),
            "bad",
        );
        add(
            &conn,
            "x",
            "custom read",
            w,
            Some("2026-01-01T00:00:00Z"),
            "bad",
        );
        add(
            &conn,
            "w",
            "other read",
            w,
            Some("2026-01-01T00:00:00Z"),
            "bad",
        );
        add(
            &conn,
            "v",
            "custom read",
            w,
            Some("2026-01-01T00:00:00+00:00"),
            "bad",
        );
        add(&conn, "u", "fallback", w, Some(""), "2025-12-31");
        add(&conn, "t", "missing", w, None, "invalid");
        let expected = json!({"compatibility_required": false, "commands": [
            ["custom read",w,"2026-01-01T00:00:00Z"],
            ["other read",w,"2026-01-01T00:00:00Z"],
            ["fallback",w,"2025-12-31"],
            ["missing",w,null],
        ]});
        assert_eq!(call(&conn, true), expected);
        assert_eq!(call(&conn, false)["commands"][0][2], Value::Null);
    }

    #[test]
    fn caps_first_five_hundred_then_first_hundred_without_filter_refill() {
        let conn = setup();
        let w = workspace();
        for n in 0..501 {
            let command = if n >= 400 {
                format!("custom-{n}")
            } else if n == 0 {
                "outside-limit".to_owned()
            } else {
                "tool:filtered".to_owned()
            };
            add(
                &conn,
                &format!("{n:04}"),
                &command,
                w,
                Some("2026-01-01"),
                "bad",
            );
        }
        let result = call(&conn, true);
        let rows = result["commands"].as_array().unwrap();
        assert_eq!(rows.len(), 100);
        assert_eq!(rows[0][0], "custom-500");
        assert_eq!(rows[99][0], "custom-401");
        assert!(rows.iter().all(|row| row[0] != "outside-limit"));

        conn.execute(
            "update approval_requests set raw_command_text='tool:filtered' where request_id!='0000'",
            [],
        )
        .unwrap();
        assert_eq!(call(&conn, true)["commands"], json!([]));
    }

    #[test]
    fn aliases_and_oversized_history_explicitly_use_legacy() {
        let conn = setup();
        let alias = if cfg!(windows) { r"C:\w\.\x" } else { "/w/./x" };
        add(&conn, "a", "custom", alias, None, "2026-01-01");
        assert_eq!(call(&conn, true), compatibility());
        conn.execute("delete from approval_requests", []).unwrap();
        add(
            &conn,
            "a",
            &"x".repeat(MAX_READ_BYTES as usize),
            workspace(),
            None,
            "2026-01-01",
        );
        assert_eq!(call(&conn, true), compatibility());
    }

    #[test]
    fn oversized_output_refuses_the_projection_without_truncation() {
        let conn = setup();
        let w = workspace();
        for n in 0..100 {
            let command = format!("{n:03}{}", "😀".repeat(4093));
            add(&conn, &format!("{n:03}"), &command, w, None, "2026-01-01");
        }
        assert_eq!(call(&conn, true), compatibility());
    }

    #[test]
    fn snapshot_only() {
        use crate::guard_store_op_kind::{method_kind, Kind};
        assert!(matches!(method_kind(METHOD), Some(Kind::Snapshot)));
        assert!(crate::resident_op_features::RESIDENT_OP_FEATURES.contains(&FEATURE));
    }
}
