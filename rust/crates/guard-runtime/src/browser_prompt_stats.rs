//! `browser_prompt_stats` (BP-T171): how often each browser review was raised
//! and how the user answered it, per site, driver and intent.
//!
//! A row holds digests and counts only. The site is the origin digest a site
//! grant already files, the driver is the identity hash the intent already
//! carries, and the intent is the catalog code (`browser.navigate`). No web
//! address, path, argument or command text is stored, and no route sends the
//! table off the device. The counts feed the Browser area's per-site count and
//! the release miner (BP-T187); they never change a decision.
//!
//! A row is counted when an approval row with a browser intent is first
//! inserted, and again when a pending one is answered. A failure here never
//! fails the approval write that called it.

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{Map, Value};

use crate::context_digest::python_strip;

const CREATE: &str = "create table if not exists browser_prompt_stats (
        site_digest text not null,
        driver_digest text not null,
        intent text not null,
        raised integer not null default 0,
        allowed integer not null default 0,
        denied integer not null default 0,
        primary key (site_digest, driver_digest, intent)
    )";

const MAX_ORIGIN_CHARS: usize = 512;
const NO_SITE: &str = "none";
const UNCLASSIFIED: &str = "unclassified";
const INTENT_MAX_BYTES: usize = 64;

/// The counted key of one browser intent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PromptKey {
    pub(crate) site_digest: String,
    pub(crate) driver_digest: String,
    pub(crate) intent: String,
}

/// The digest of a site's origin: the same origin digest a site grant files
/// (`browser_site_grant`), so the Browser area can match a count to the grant
/// that would cover it and name the site only where it already names it.
pub(crate) fn site_digest(origin: &str) -> Option<String> {
    let origin = python_strip(origin);
    (!origin.is_empty()
        && origin.len() <= MAX_ORIGIN_CHARS
        && origin.bytes().all(|byte| byte.is_ascii_graphic()))
    .then(|| guard_policy_snapshot::digest_bytes(origin.as_bytes()))
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_intent_code(value: &str) -> bool {
    (1..=INTENT_MAX_BYTES).contains(&value.len())
        && value.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// The key of a filed browser intent. Anything that is not a digest or a
/// catalog code is replaced, so no call text can reach a row.
pub(crate) fn key(intent: &Map<String, Value>) -> PromptKey {
    let site_digest = intent
        .get("target_origin")
        .and_then(Value::as_str)
        .and_then(site_digest)
        .unwrap_or_else(|| NO_SITE.to_owned());
    let driver_digest = ["driver_identity_hash", "mcp_server_identity_hash"]
        .into_iter()
        .filter_map(|field| intent.get(field).and_then(Value::as_str))
        .find(|value| is_hex_digest(value))
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let intent = intent
        .get("intent")
        .and_then(Value::as_str)
        .filter(|code| is_intent_code(code))
        .unwrap_or(UNCLASSIFIED)
        .to_owned();
    PromptKey {
        site_digest,
        driver_digest,
        intent,
    }
}

fn bump(connection: &Connection, key: &PromptKey, column: &str) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE)?;
    connection.execute(
        &format!(
            "insert into browser_prompt_stats (site_digest, driver_digest, intent, {column}) \
             values (?1, ?2, ?3, 1) \
             on conflict (site_digest, driver_digest, intent) \
             do update set {column} = {column} + 1"
        ),
        params![key.site_digest, key.driver_digest, key.intent],
    )?;
    Ok(())
}

/// Count a browser review that was just raised. A request without a browser
/// intent is not a browser review and counts nothing.
pub(crate) fn record_raised(connection: &Connection, intent: Option<&Map<String, Value>>) {
    if let Some(intent) = intent {
        let _ = bump(connection, &key(intent), "raised");
    }
}

/// Count the user's answer to a pending browser review, before the caller
/// resolves it. A row that is no longer pending was already counted.
pub(crate) fn record_answer(connection: &Connection, request_id: &str, action: &Value) {
    let _ = answer(connection, request_id, action);
}

fn answer(connection: &Connection, request_id: &str, action: &Value) -> rusqlite::Result<()> {
    let row = connection
        .query_row(
            "select status, browser_intent_json from approval_requests where request_id = ?1",
            params![request_id],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                ))
            },
        )
        .optional()?;
    let Some((Some(status), Some(intent))) = row else {
        return Ok(());
    };
    if status != "pending" {
        return Ok(());
    }
    let Ok(Value::Object(intent)) = serde_json::from_str::<Value>(&intent) else {
        return Ok(());
    };
    let column = if action.as_str() == Some("allow") {
        "allowed"
    } else {
        "denied"
    };
    bump(connection, &key(&intent), column)
}

#[cfg(test)]
#[path = "browser_prompt_stats_tests.rs"]
mod tests;
