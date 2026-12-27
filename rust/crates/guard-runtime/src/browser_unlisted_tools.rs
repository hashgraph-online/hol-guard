//! `GET /v1/browser/drivers/unlisted`: recent approvals whose stored tool identity matches a
//! built-in profile, but whose tool is not listed in that profile.
//!
//! This is local informational evidence, not a live inventory or verified driver provenance.
//! It returns only profile ids, bounded tool names and counts. Tool names can contain private
//! identifiers even when syntactically valid. No arguments or sites leave this route.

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
/// Refuse to copy or parse oversized approval fields. A bounded sample may
/// omit rows and must visibly report that uncertainty.
const MAX_ROW_BYTES: i64 = 1024 * 1024;
const MAX_SAMPLE_BYTES: i64 = 8 * 1024 * 1024;
const TOOL_NAME_MAX_BYTES: usize = 64;

/// Whether this module answers `method path`.
pub(crate) fn owns(method: &str, path: &str) -> bool {
    method == "GET" && path == UNLISTED
}

pub(crate) fn answer(context: &BrowserContext<'_>) -> RouteAnswer {
    let counted = match table_exists(context.connection, "approval_requests") {
        Ok(true) => counts(context.connection),
        Ok(false) => return unavailable("approval_table_missing"),
        Err(failure) => return unavailable(failure),
    };
    match counted {
        Ok(sample) => ok(json!({
            "partial": sample.partial || sample.counts.len() > MAX_LISTED,
            "sampled": sample.sampled,
            "tools": rows(sample.counts),
        })),
        Err(failure) => unavailable(failure),
    }
}

type Counts = BTreeMap<(String, String), u64>;

#[derive(Default)]
struct Sample {
    counts: Counts,
    sampled: usize,
    partial: bool,
}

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

// Only keys, ordering fields and scalar byte lengths are sorted/accumulated
// in the CTE; raw cells cross into Rust only if both budgets admit the row.
// The statement gives one consistent SQLite read snapshot.
const SAMPLE_SQL: &str = "with recent as materialized (
    select rowid as record_rowid, request_id, created_at
    from approval_requests order by created_at desc, request_id, rowid limit ?1
), sized as materialized (
    select r.record_rowid, r.request_id, r.created_at,
      coalesce(length(cast(a.harness as blob)), 0)
      + coalesce(length(cast(a.action_envelope_json as blob)), 0)
      + coalesce(length(cast(a.browser_intent_json as blob)), 0) as bytes
    from recent r join approval_requests a on a.rowid = r.record_rowid
), budgeted as (
    select record_rowid, request_id, created_at, bytes,
      sum(case when bytes <= ?2 then bytes else 0 end)
        over (order by created_at desc, request_id, record_rowid rows unbounded preceding) as total
    from sized
)
select b.bytes <= ?2 and b.total <= ?3,
    case when b.bytes <= ?2 and b.total <= ?3 then a.harness end,
    case when b.bytes <= ?2 and b.total <= ?3 then a.action_envelope_json end,
    case when b.bytes <= ?2 and b.total <= ?3 then a.browser_intent_json end
from budgeted b join approval_requests a on a.rowid = b.record_rowid
order by b.created_at desc, b.request_id, b.record_rowid";

fn counts(connection: &Connection) -> rusqlite::Result<Sample> {
    let mut sample = Sample::default();
    let mut statement = connection.prepare(SAMPLE_SQL)?;
    let mut stored = statement.query(params![MAX_READ, MAX_ROW_BYTES, MAX_SAMPLE_BYTES])?;
    while let Some(row) = stored.next()? {
        sample.sampled += 1;
        if !row.get::<_, bool>(0)? {
            sample.partial = true;
            continue;
        }
        let harness = row.get::<_, Option<String>>(1)?.unwrap_or_default();
        let envelope = row
            .get::<_, Option<String>>(2)?
            .and_then(|text| serde_json::from_str::<Value>(&text).ok());
        let Some(envelope @ Value::Object(_)) = envelope else {
            sample.partial = true;
            continue;
        };
        let intent = match row.get::<_, Option<String>>(3)? {
            Some(text) => match serde_json::from_str::<Value>(&text) {
                Ok(intent) => intent,
                Err(_) => {
                    sample.partial = true;
                    continue;
                }
            },
            None => Value::Null,
        };
        let found = unlisted_tool(first_party_browser_drivers(), &harness, &envelope, &intent);
        if let Some((driver, tool)) = found {
            if is_tool_name(&tool) {
                *sample.counts.entry((driver, tool)).or_default() += 1;
            } else {
                sample.partial = true;
            }
        }
    }
    Ok(sample)
}

/// Bound syntax only; even a valid name may contain private identifying data.
fn is_tool_name(name: &str) -> bool {
    (1..=TOOL_NAME_MAX_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[cfg(test)]
#[path = "browser_unlisted_tools_tests.rs"]
mod tests;
