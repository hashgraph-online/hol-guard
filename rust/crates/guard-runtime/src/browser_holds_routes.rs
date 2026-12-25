//! The steps Guard held without asking anyone, for the Browser area (PRD F4 and X14).
//!
//! | Route                       | Method | Answer                                          |
//! | --------------------------- | ------ | ----------------------------------------------- |
//! | `/v1/browser/holds`         | GET    | the held steps, newest first, and why           |
//! | `/v1/browser/holds/wrong`   | POST   | saves a report that Guard was wrong to hold one |
//!
//! A held step is an ordinary review nobody was called to. Its Allow once and Always allow are on
//! the review itself, one click from this list, behind the same approval gate as every other.
//! Nothing here can produce an allow.
//!
//! A report stays on this device. It is a row for the benign gate with every value masked, so the
//! person can hand it to the people who fix Guard without handing over what the agent sent.

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

use crate::browser_ask_expiry::{
    approvals_exist, intent_fields, now_text, request_id, ASK_NOT_FOUND,
};
use crate::browser_leak::sentence;
use crate::browser_report_prompt_command::gate_row;
use crate::browser_routes::{
    error, ok, read_body, unavailable, BrowserContext, RouteAnswer, INVALID_REQUEST,
    STORE_UNAVAILABLE,
};
use crate::guard_store_approval_page_reads::NOT_HELD;

pub(crate) const HOLDS: &str = "/v1/browser/holds";
pub(crate) const WRONG: &str = "/v1/browser/holds/wrong";
/// Most held steps one list answers with.
const MAX_LISTED: usize = 50;

const CREATE_REPORTS: &str = "create table if not exists browser_hold_reports (
        request_id text primary key,
        reported_at text not null,
        gate_row_json text not null
    )";

/// Whether this module answers `method path`.
pub(crate) fn owns(method: &str, path: &str) -> bool {
    matches!((method, path), ("GET", HOLDS) | ("POST", WRONG))
}

/// Answer one authenticated request to a route [`owns`] names.
pub(crate) fn answer(context: &BrowserContext<'_>, path: &str, body: &[u8]) -> RouteAnswer {
    let answer = if path == HOLDS {
        list(context.connection).map_err(unavailable)
    } else {
        report(context, body)
    };
    answer.unwrap_or_else(|refused| refused)
}

/// What became of a held step.
fn outcome(status: &str, action: Option<&str>) -> &'static str {
    match (status, action) {
        ("pending", _) => "held",
        (_, Some("allow")) => "allowed",
        (_, Some(_)) => "blocked",
        _ => "expired",
    }
}

fn list(connection: &Connection) -> rusqlite::Result<RouteAnswer> {
    if !approvals_exist(connection)? {
        return Ok(ok(json!({ "holds": [] })));
    }
    connection.execute_batch(CREATE_REPORTS)?;
    let mut statement = connection.prepare(&format!(
        "select a.request_id, a.harness, a.browser_intent_json, a.risk_summary, a.created_at, \
         a.status, a.resolution_action, r.gate_row_json from approval_requests a \
         left join browser_hold_reports r on r.request_id = a.request_id \
         where not ({NOT_HELD}) order by a.created_at desc, a.request_id limit ?1"
    ))?;
    let rows = statement.query_map(params![MAX_LISTED as i64], |row| {
        let intent: Option<String> = row.get(2)?;
        let (intent, _) = intent_fields(intent.as_deref());
        let reason = row.get::<_, Option<String>>(3)?.unwrap_or_default();
        let status = row.get::<_, Option<String>>(5)?.unwrap_or_default();
        let action: Option<String> = row.get(6)?;
        let report: Option<String> = row.get(7)?;
        Ok(json!({
            "request_id": row.get::<_, String>(0)?,
            "harness": row.get::<_, Option<String>>(1)?.unwrap_or_default(),
            "intent": intent,
            // Guard's own words. They name the two places and never the text.
            "why": sentence(&reason),
            "held_at": row.get::<_, Option<String>>(4)?,
            "outcome": outcome(&status, action.as_deref()),
            "report": report.and_then(|text| serde_json::from_str::<Value>(&text).ok()),
        }))
    })?;
    let holds = rows.collect::<rusqlite::Result<Vec<Value>>>()?;
    Ok(ok(json!({ "holds": holds })))
}

fn report(context: &BrowserContext<'_>, body: &[u8]) -> Result<RouteAnswer, RouteAnswer> {
    let fields = read_body(body)?;
    if fields.keys().any(|key| key != "request_id") {
        return Err(error(400, INVALID_REQUEST));
    }
    let id = request_id(&fields)?;
    let now = now_text(context.now_ms).ok_or_else(|| error(400, INVALID_REQUEST))?;
    let connection = context.connection;
    if !is_held(connection, &id).map_err(unavailable)? {
        return Err(error(404, ASK_NOT_FOUND));
    }
    let row = gate_row(connection, &id)
        .map_err(|()| error(503, STORE_UNAVAILABLE))?
        .ok_or_else(|| error(404, ASK_NOT_FOUND))?;
    save(connection, &id, &now, &row).map_err(unavailable)?;
    Ok(ok(json!({ "request_id": id, "report": row })))
}

fn is_held(connection: &Connection, id: &str) -> rusqlite::Result<bool> {
    if !approvals_exist(connection)? {
        return Ok(false);
    }
    connection
        .query_row(
            &format!("select 1 from approval_requests where request_id = ?1 and not ({NOT_HELD})"),
            params![id],
            |_| Ok(()),
        )
        .optional()
        .map(|found| found.is_some())
}

/// A second report of the same step replaces the first.
fn save(connection: &Connection, id: &str, now: &str, row: &Value) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE_REPORTS)?;
    connection.execute(
        "insert or replace into browser_hold_reports (request_id, reported_at, gate_row_json) \
         values (?1, ?2, ?3)",
        params![id, now, row.to_string()],
    )?;
    Ok(())
}

/// Forget the reports whose approval row storage cleanup deleted, so they never outgrow the
/// approval table's own limits.
pub(crate) fn forget_deleted_reports(connection: &Connection) -> rusqlite::Result<usize> {
    let kept = connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'browser_hold_reports'",
            [],
            |_| Ok(()),
        )
        .optional()?;
    if kept.is_none() || !approvals_exist(connection)? {
        return Ok(0);
    }
    connection.execute(
        "delete from browser_hold_reports where request_id not in \
         (select request_id from approval_requests)",
        [],
    )
}

#[cfg(test)]
#[path = "browser_holds_routes_tests.rs"]
mod tests;
