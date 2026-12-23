//! `GET /v1/browser/drivers/unlisted`: browser tools no shipped profile types yet, with how often
//! each one asked.
//!
//! A driver that gains or renames a tool makes every call to that tool an unclassified review. This
//! counts those reviews in the newest stored approvals, so the Browser area can offer an anonymized
//! report. It opens nothing new and keeps nothing: the counts come from the approvals Guard already
//! holds. A row carries the shipped driver id, the tool name and a number. A tool of a server Guard
//! has no shipped profile for is never listed, and neither is a name that is not a plain tool name.

use std::collections::BTreeMap;

use rusqlite::{params, Connection};
use serde_json::{json, Value};

use guard_command::browser_first_party_drivers::first_party_browser_drivers;

use crate::browser_report_prompt_command::unlisted_tool;
use crate::browser_routes::{ok, unavailable, BrowserContext, RouteAnswer};
use crate::local_store_read::table_exists;

pub(crate) const UNLISTED: &str = "/v1/browser/drivers/unlisted";
/// The newest approvals one answer reads.
const MAX_READ: i64 = 1_000;
const MAX_LISTED: usize = 64;
const TOOL_NAME_MAX_BYTES: usize = 64;

/// Whether this module answers `method path`.
pub(crate) fn owns(method: &str, path: &str) -> bool {
    method == "GET" && path == UNLISTED
}

pub(crate) fn answer(context: &BrowserContext<'_>) -> RouteAnswer {
    let counted = match table_exists(context.connection, "approval_requests") {
        Ok(true) => counts(context.connection),
        Ok(false) => Ok(Counts::new()),
        Err(failure) => return unavailable(failure),
    };
    match counted {
        Ok(counts) => ok(json!({ "tools": rows(counts) })),
        Err(failure) => unavailable(failure),
    }
}

type Counts = BTreeMap<(String, String), u64>;

/// Most asked first, then by name.
fn rows(counts: Counts) -> Vec<Value> {
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    counts
        .into_iter()
        .take(MAX_LISTED)
        .map(|((driver, tool), asks)| json!({ "driver": driver, "tool": tool, "asks": asks }))
        .collect()
}

fn counts(connection: &Connection) -> rusqlite::Result<Counts> {
    let mut counts = Counts::new();
    let mut statement = connection.prepare(
        "select harness, action_envelope_json, browser_intent_json from approval_requests
         order by created_at desc, request_id limit ?1",
    )?;
    let mut stored = statement.query(params![MAX_READ])?;
    while let Some(row) = stored.next()? {
        let harness = row.get::<_, Option<String>>(0)?.unwrap_or_default();
        let parse = |cell: Option<String>| {
            cell.and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .unwrap_or(Value::Null)
        };
        let envelope = parse(row.get(1)?);
        let intent = parse(row.get(2)?);
        let found = unlisted_tool(first_party_browser_drivers(), &harness, &envelope, &intent);
        if let Some((driver, tool)) = found.filter(|(_, tool)| is_tool_name(tool)) {
            *counts.entry((driver, tool)).or_default() += 1;
        }
    }
    Ok(counts)
}

/// A name that can only be a tool name. Anything else could carry text from the call.
fn is_tool_name(name: &str) -> bool {
    (1..=TOOL_NAME_MAX_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[cfg(test)]
#[path = "browser_unlisted_tools_tests.rs"]
mod tests;
