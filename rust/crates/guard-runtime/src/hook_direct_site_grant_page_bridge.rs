//! The Claude Code bridge's two steps around a browser MCP call, so the page the hook remembers
//! never outlives a call that may leave it, whichever lane decides the call.
//!
//! - [`settle`] runs before the resident or the daemon sees a `PreToolUse` call. Any MCP call
//!   other than a routine read that names no page clears what the harness session remembered,
//!   including a call a lane would defer or allow outright. A clear that fails stops the call: the
//!   page it may change would otherwise stay remembered.
//! - [`confirm`] runs on a navigation's `PostToolUse`. A site grant recorded the navigation's
//!   origin as pending; the page the driver reports in its answer has to be on that origin, so a
//!   navigation that redirected elsewhere leaves nothing a later read could be scoped to.

use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Map, Value};

use super::super::super::review_request::browser::{browser_intent, HookLaunch};
use super::super::relay::untargeted_read;
use super::{
    now_unix, pending_digest, scope, session_digest, writable, HARNESS, NAVIGATION_INTENT,
};
use crate::browser_debug_ports::harness_session_digest;
use crate::browser_page_scope::web_page_origin;
use crate::browser_session_store::{
    browser_session, forget_current_origins, record_browser_session, BrowserSessionObservation,
};
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::local_store_read::STORE_FILE_NAME;
use crate::mcp_relay_browser_page::reported_page_url;

const PRE_TOOL_USE: &str = "PreToolUse";

/// Whether a `PreToolUse` call may go on to be decided. `false` only when the harness session
/// may still remember a page this call can leave and the clear failed.
pub(crate) fn settle(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &Path,
    launch: HookLaunch<'_>,
) -> bool {
    if harness != HARNESS || !is_mcp(payload) {
        return true;
    }
    let Some(harness_session) = harness_session_digest(harness, &Value::Object(payload.clone()))
    else {
        return true;
    };
    // Even when the active database name is missing, recovery may still have
    // page state to restore. A mutating call must not pass an unsettled page.
    let _gate = match hold_storage_gate(guard_home, Duration::ZERO) {
        Ok(gate) => gate,
        Err(error) => return error.kind() == ErrorKind::NotFound,
    };
    let store = guard_home.join(STORE_FILE_NAME);
    if !store.is_file() || remembered(&store, &harness_session) == Some(false) {
        return true;
    }
    if guard_home
        .to_str()
        .and_then(|home| browser_intent(harness, payload, home, launch))
        .is_some_and(|intent| untargeted_read(&intent, &risks_of(&intent)).is_some())
    {
        return true;
    }
    writable(&store).is_some_and(|connection| {
        forget_current_origins(&connection, HARNESS, &harness_session).is_ok()
    })
}

/// Confirms the page a site-granted navigation opened from its `PostToolUse` answer.
pub(crate) fn confirm(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &Path,
    launch: HookLaunch<'_>,
) {
    if harness != HARNESS || !is_mcp(payload) {
        return;
    }
    let Ok(_gate) = hold_storage_gate(guard_home, Duration::ZERO) else {
        return;
    };
    let store = guard_home.join(STORE_FILE_NAME);
    if !store.is_file() {
        return;
    }
    // The call is read as it was decided.
    let mut call = payload.clone();
    call.insert("hook_event_name".to_owned(), json!(PRE_TOOL_USE));
    let Some(intent) = guard_home
        .to_str()
        .and_then(|home| browser_intent(harness, &call, home, launch))
    else {
        return;
    };
    if intent.get("intent").and_then(Value::as_str) != Some(NAVIGATION_INTENT) {
        return;
    }
    let Some((harness_session, driver, mode)) = scope(harness, &call, &intent) else {
        return;
    };
    let Some(connection) = writable(&store) else {
        return;
    };
    let now = now_unix();
    let Ok(Some(pending)) =
        browser_session(&connection, &pending_digest(&driver, &harness_session), now)
    else {
        return;
    };
    // A pending page is confirmed once, or dropped.
    if forget_current_origins(&connection, HARNESS, &harness_session).is_err() {
        return;
    }
    let requested = pending.current_origin.as_deref().and_then(web_page_origin);
    let asked = intent
        .get("target_origin")
        .and_then(Value::as_str)
        .and_then(web_page_origin);
    let reported = payload
        .get("tool_response")
        .and_then(reported_answer)
        .and_then(|url| web_page_origin(&url));
    let Some(origin) = requested.filter(|origin| {
        asked.as_ref() == Some(origin)
            && reported.as_ref() == Some(origin)
            && pending.profile_mode == mode
            && pending.driver_identity_hash == driver
    }) else {
        return;
    };
    let _ = record_browser_session(
        &connection,
        &BrowserSessionObservation {
            session_digest: &session_digest(&driver, &harness_session),
            harness: HARNESS,
            harness_session_digest: &harness_session,
            driver_identity_hash: &driver,
            profile_mode: mode,
            origin: Some(&origin),
            debugging_port: None,
            now_unix: now,
        },
    );
}

/// The page URL a driver reports in a harness's `tool_response`: the MCP content list, the MCP
/// result object, or one text.
fn reported_answer(response: &Value) -> Option<String> {
    let result = match response {
        Value::Array(content) => json!({ "content": content }),
        Value::Object(object) if object.contains_key("content") => response.clone(),
        Value::String(text) => json!({ "content": [{ "type": "text", "text": text }] }),
        _ => return None,
    };
    reported_page_url(&json!({ "result": result }))
}

/// Whether the harness session has a page remembered or pending. `None` when the store cannot
/// tell, which the caller treats as remembered.
fn remembered(store: &Path, harness_session: &str) -> Option<bool> {
    let connection = Connection::open_with_flags(store, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let table: Option<i64> = connection
        .query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'guard_browser_sessions'",
            [],
            |row| row.get(0),
        )
        .optional()
        .ok()?;
    if table.is_none() {
        return Some(false);
    }
    connection
        .query_row(
            "select 1 from guard_browser_sessions where harness = ? and harness_session_digest = ? \
             and current_origin is not null limit 1",
            params![HARNESS, harness_session],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .map(|row| row.is_some())
}

fn is_mcp(payload: &Map<String, Value>) -> bool {
    payload
        .get("tool_name")
        .and_then(Value::as_str)
        .is_some_and(|name| name.starts_with("mcp__"))
}

fn risks_of(intent: &Value) -> Vec<String> {
    intent
        .get("risk_categories")
        .and_then(Value::as_array)
        .map(|risks| {
            risks
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[path = "hook_direct_site_grant_page_bridge_tests.rs"]
mod tests;
