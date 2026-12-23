//! Read-only report for `hol-guard codebases list`.
//!
//! The initial page fixes admission and run rowid bounds. Each page joins
//! worktree fields and the newest eligible state in one read, never carrying
//! findings or coverage across the wire. Fields of already-admitted rows can
//! still change between pages, as in the separate legacy listings.

use rusqlite::Connection;
use serde_json::{json, Value};

use super::{cursor_parts, PAGE_BYTES};
use crate::guard_store_args::Args;
use crate::guard_store_db::{int, query_each, text, value_error, Row, StoreResult};

const WARNING: &str =
    "Background checks are turned off in Guard settings (workspace_assessment_enabled), so none will run.";
const EMPTY: &str =
    "Guard checks no codebases on this machine. Add one with `hol-guard codebases add` from its folder.";
const HEADING: &str = "Codebases Guard checks on this machine:";
const MAX_PAGE_ROWS: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Text,
}

struct Cutoff {
    admissions: i64,
    runs: i64,
}

pub(super) fn report(connection: &Connection, args: &Args) -> StoreResult<Value> {
    report_page(connection, args, PAGE_BYTES)
}

fn report_page(connection: &Connection, args: &Args, budget: usize) -> StoreResult<Value> {
    if args
        .0
        .keys()
        .any(|key| !matches!(key.as_str(), "report_format" | "checks_disabled" | "after"))
    {
        return value_error("unsupported Codebases report argument");
    }
    let format = match args.str("report_format")? {
        "json" => Format::Json,
        "text" => Format::Text,
        _ => return value_error("report_format must be json or text"),
    };
    let warning = match args.raw("checks_disabled") {
        Some(Value::Bool(disabled)) => disabled.then_some(WARNING),
        _ => return value_error("checks_disabled must be a boolean"),
    };

    let after = args.raw("after");
    let mut params = Vec::new();
    let mut where_after = "";
    let cutoff = if let Some(after) = after {
        let [Some(admitted), Some(worktree), Some(codebase), Some(admissions), Some(runs)] =
            cursor_parts::<5>(after)
        else {
            return value_error("after must name the last reported codebase and its cutoff");
        };
        let known_bounds = admissions
            .as_i64()
            .zip(runs.as_i64())
            .filter(|(admissions, runs)| *admissions > 0 && *runs >= 0);
        let Some((admissions, runs)) = known_bounds else {
            return value_error("after must name the last reported codebase and its cutoff");
        };
        if admitted.as_i64().is_none_or(|value| value < 0)
            || !bounded_key(worktree)
            || !bounded_key(codebase)
        {
            return value_error("after must name the last reported codebase and its cutoff");
        }
        params.extend([admitted.clone(), worktree.clone(), codebase.clone()]);
        where_after = "and (s.admitted_at_ms, s.worktree_key, s.codebase_key) > (?3, ?4, ?5)";
        Cutoff { admissions, runs }
    } else {
        connection.query_row(
            "select
                (select coalesce(max(rowid), 0) from workspace_assessment_state),
                (select coalesce(max(rowid), 0) from workspace_assessment_runs)",
            [],
            |row| {
                Ok(Cutoff {
                    admissions: row.get(0)?,
                    runs: row.get(1)?,
                })
            },
        )?
    };
    params.splice(..0, [json!(cutoff.admissions), json!(cutoff.runs)]);

    // The existing (codebase_key, worktree_key, created_at_ms) index
    // narrows each latest-run lookup. run_id is the legacy tie-breaker.
    let sql = format!(
        "select s.codebase_key, s.worktree_key, s.private_root as root,
                s.dirty_generation, s.last_completed_generation, s.last_scan_at_ms,
                s.paused, s.admitted_at_ms,
                exists (select 1 from workspace_assessment_ended_admissions e
                        where e.codebase_key = s.codebase_key and e.worktree_key = s.worktree_key)
                    as ended,
                (select r.state from workspace_assessment_runs r
                 where r.codebase_key = s.codebase_key and r.worktree_key = s.worktree_key
                   and r.rowid <= ?2
                 order by r.created_at_ms desc, r.run_id desc limit 1) as newest_state
         from workspace_assessment_state s
         where s.rowid <= ?1 {where_after}
         order by s.admitted_at_ms, s.worktree_key, s.codebase_key
         limit {row_limit}",
        row_limit = MAX_PAGE_ROWS + 1,
    );
    let mut json_rows = Vec::new();
    let mut lines = String::new();
    let mut bytes = 0usize;
    let mut rows = 0usize;
    let mut last = Value::Null;
    let mut next = Value::Null;
    query_each(connection, &sql, &params, |mut row: Row| {
        let cursor = json!([
            row["admitted_at_ms"],
            row["worktree_key"],
            row["codebase_key"],
            cutoff.admissions,
            cutoff.runs,
        ]);
        let paused = int(&row, "paused") == 1;
        let stale = int(&row, "last_completed_generation") < int(&row, "dirty_generation");
        let state = check_state(
            paused,
            stale,
            row.remove("newest_state").as_ref().and_then(Value::as_str),
        );
        let mut line = String::new();
        let length = if format == Format::Json {
            let ended = int(&row, "ended") == 1;
            row.insert("paused".to_owned(), json!(paused));
            row.insert("ended".to_owned(), json!(ended));
            row.insert("stale".to_owned(), json!(stale));
            row.insert("check_state".to_owned(), json!(state));
            encoded_length(&row)
        } else {
            line = format!("  {}  ({state})\n", text(&row, "root"));
            encoded_length(&line)
        };
        if rows > 0 && (rows >= MAX_PAGE_ROWS || bytes.saturating_add(length) > budget) {
            next = last.take();
            return Ok(false);
        }
        bytes = bytes.saturating_add(length);
        rows += 1;
        last = cursor;
        if format == Format::Json {
            json_rows.push(Value::Object(row));
        } else {
            lines.push_str(&line);
        }
        Ok(true)
    })?;

    Ok(if format == Format::Json {
        json!({"items":json_rows, "next":next, "warning":warning})
    } else {
        let mut rendered = String::new();
        if after.is_none() {
            rendered.push_str(if last.is_null() && next.is_null() {
                EMPTY
            } else {
                HEADING
            });
            rendered.push('\n');
        }
        rendered.push_str(&lines);
        if next.is_null() {
            if let Some(warning) = warning {
                rendered.push_str(warning);
                rendered.push('\n');
            }
        }
        json!({"text":rendered, "next":next})
    })
}

fn bounded_key(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|key| !key.is_empty() && key.chars().count() <= 64)
}

fn encoded_length(value: &impl serde::Serialize) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |encoded| encoded.len().saturating_add(1))
}

fn check_state(paused: bool, stale: bool, newest: Option<&str>) -> &'static str {
    if paused {
        return "paused";
    }
    match newest {
        None => "waiting to check",
        Some("queued" | "running") => "checking",
        Some("failed") => "last check failed",
        Some("partial") => "partly checked",
        Some(_) if stale => "changed since last check",
        Some(_) => "up to date",
    }
}

#[cfg(test)]
#[path = "guard_store_codebase_report_tests.rs"]
mod tests;
