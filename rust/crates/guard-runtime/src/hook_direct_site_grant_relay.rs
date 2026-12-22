//! BP-T065: a browser read that names no page, on a server Guard's own relay wraps.
//!
//! A snapshot, a console read or a screenshot names no URL, so the hook cannot tell which site it
//! acts on and no site grant can cover it there (PRD 5.5). The relay can: it confirms the page the
//! driver has open (`mcp_relay_core_probe.rs`) and decides the call against that page, the user's
//! site grants and site blocks. When the relay sees the call, the hook leaves it to the relay
//! instead of asking first.
//!
//! The hook leaves a call to the relay only when all of these hold:
//! - it is the plain browser review a site grant may answer ([`super::site_selectors`]);
//! - the call is an inspection with no target and a clean surface, and is routine apart from a
//!   shared profile;
//! - every launch the harness declares for the server is this runtime's own `mcp-relay`
//!   (`policy_enforcement_browser_launch.rs`), so the relay is on the call's path, and each relay
//!   decides with the Guard home whose grants the hook read;
//! - the approval gate saved a site grant for the call's driver. Under a shared profile, such as a
//!   remote-debugging attach, only a `session-site` grant may cover a call (PRD 5.5), so the grant
//!   must be one bound to this harness session.
//!
//! A call that types a saved browser secret (BPN-T074) is left to the relay the same way, with no
//! grant needed: only the relay knows whether the page is on the site the secret is bound to, and
//! it asks before the first use whatever grant covers the page.
//!
//! Leaving a call to the relay grants nothing: the relay applies its full policy, so a page no
//! grant covers, or a site the user blocked, is still reviewed or blocked there.

use std::path::Path;

use guard_command::browser_driver_match::BrowserToolCallIdentity;
use guard_command::hook_responses::Object;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Map, Value};

use super::super::review_request::browser::HookLaunch;
use crate::browser_fill;
use crate::browser_grant_eligibility::{grant_tier, surface_clean, GrantTier};
use crate::local_store_read::{open_read_only_cached, STORE_FILE_NAME};
use crate::mcp_tool_policy_grants::category_for;

/// The intent of a call that reads the open page.
const INSPECT_INTENT: &str = "browser.inspect";
/// The prefix every site grant selector of a driver starts with (`browser_site_grant.rs`).
const SELECTOR_PREFIX: &str = "browser-grant:v2:";
/// The hook event a payload that names none is read as.
const DEFAULT_EVENT: &str = "PreToolUse";
pub(crate) const RELAY_REASON_CODE: &str = "browser-relay-page-check";
const RELAY_REASON: &str =
    "Guard's relay checks the open page against your approvals before this browser call runs.";

/// Whether the relay, not the hook, decides this call. `intent` and `risks` are the scoped
/// intent and risk categories the hook files for it.
pub(crate) fn relay_decides(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
    intent: &Value,
    risks: &[String],
) -> bool {
    if types_saved_secret(harness, payload, intent) {
        return launch_relayed(harness, payload, guard_home, launch);
    }
    let Some((driver, tier)) = untargeted(intent, risks) else {
        return false;
    };
    let session = match tier {
        GrantTier::Routine => None,
        GrantTier::SharedSession => match hex_text(intent, "session_ref_digest") {
            Some(session) => Some(session),
            None => return false,
        },
    };
    launch_relayed(harness, payload, guard_home, launch)
        && driver_granted(Path::new(guard_home), harness, driver, session)
}

/// Whether the call types a saved browser secret by its placeholder.
fn types_saved_secret(harness: &str, payload: &Map<String, Value>, intent: &Value) -> bool {
    let text = |key| intent.get(key).and_then(Value::as_str);
    let Some(tool) = text("mcp_tool_name") else {
        return false;
    };
    let payload = Value::Object(payload.clone());
    let call = guard_command::browser_hook_mcp::hook_browser_mcp_call(harness, &payload);
    let Some(arguments) = call.as_ref().and_then(|call| call.arguments.as_object()) else {
        return false;
    };
    let identity = BrowserToolCallIdentity::named(tool, text("mcp_server_name"), Some(tool));
    browser_fill::named(arguments).is_some() && browser_fill::types_text(&identity, arguments)
}

/// Whether every launch the harness declares for the call's server is this runtime's own relay,
/// bound to `guard_home`.
fn launch_relayed(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> bool {
    let event = payload
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_EVENT);
    crate::policy_enforcement::hook_launch_relayed(
        &Value::Object(payload.clone()),
        harness,
        event,
        launch.workspace.filter(|cwd| !cwd.is_empty()),
        launch.home_dir.filter(|home| !home.is_empty()),
        Path::new(guard_home),
    )
}

/// BP-T087: the handoff a site grant that allows this call records for the relay, so the relay
/// can try the grant bound to the harness session the hook read (`relay_session_handoff.rs`).
/// `None` when the call names no harness session or the launch is not Guard's own relay.
pub(crate) fn handoff(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
    intent: &Value,
) -> Option<crate::relay_session_handoff::Handoff> {
    let text = |key| intent.get(key).and_then(Value::as_str);
    let session_ref_digest = text("session_ref_digest")?.to_owned();
    let (server, tool) = (text("mcp_server_identity_hash")?, text("mcp_tool_name")?);
    let call = guard_command::browser_hook_mcp::hook_browser_mcp_call(
        harness,
        &Value::Object(payload.clone()),
    )?;
    let Value::Object(arguments) = &call.arguments else {
        return None;
    };
    let call_digest = crate::relay_session_handoff::call_digest(harness, server, tool, arguments)?;
    launch_relayed(harness, payload, guard_home, launch).then(|| {
        crate::relay_session_handoff::Handoff {
            guard_home: Path::new(guard_home).to_path_buf(),
            call_digest,
            session_ref_digest,
            server_identity_hash: server.to_owned(),
        }
    })
}

/// The driver identity hash of a routine read that names no target, or `None` for any other call.
/// The approved-call row for a browser MCP call the hook allowed on the user's approval
/// (`relay_approved_call.rs`), or `None` when the call names no browser server or tool, or its
/// launch does not run the server inside Guard's relay.
pub(crate) fn approved_call(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> Option<crate::relay_approved_call::Approved> {
    let intent = super::super::review_request::browser::browser_intent(
        harness, payload, guard_home, launch,
    )?;
    let text = |key| intent.get(key).and_then(Value::as_str);
    let (server, tool) = (text("mcp_server_identity_hash")?, text("mcp_tool_name")?);
    let call = guard_command::browser_hook_mcp::hook_browser_mcp_call(
        harness,
        &Value::Object(payload.clone()),
    )?;
    let Value::Object(arguments) = &call.arguments else {
        return None;
    };
    let call_digest = crate::relay_session_handoff::call_digest(harness, server, tool, arguments)?;
    launch_relayed(harness, payload, guard_home, launch).then(|| {
        crate::relay_approved_call::Approved {
            guard_home: Path::new(guard_home).to_path_buf(),
            call_digest,
            server_identity_hash: server.to_owned(),
        }
    })
}

/// [`approved_call`] for a call the resident admitted on an accepted status alone, which may be
/// the hook leaving the call to the relay rather than the user's approval: a read that names no
/// page and a call that types a saved secret are never handed over this way.
pub(crate) fn approved_call_admitted(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    launch: HookLaunch<'_>,
) -> Option<crate::relay_approved_call::Approved> {
    let intent = super::super::review_request::browser::browser_intent(
        harness, payload, guard_home, launch,
    )?;
    let fields = intent.as_object()?;
    let named = |key| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.trim().is_empty())
    };
    let inspection = fields.get("intent").and_then(Value::as_str) == Some(INSPECT_INTENT);
    if inspection && !named("target_origin") && !named("target_url")
        || types_saved_secret(harness, payload, &intent)
    {
        return None;
    }
    approved_call(harness, payload, guard_home, launch)
}

pub(super) fn untargeted_read<'a>(intent: &'a Value, risks: &[String]) -> Option<&'a str> {
    untargeted(intent, risks)
        .filter(|(_, tier)| *tier == GrantTier::Routine)
        .map(|(driver, _)| driver)
}

/// The driver identity hash and grant tier of an inspection that names no target and that a site
/// grant may cover, or `None` for any other call.
fn untargeted<'a>(intent: &'a Value, risks: &[String]) -> Option<(&'a str, GrantTier)> {
    let fields = intent.as_object()?;
    let text = |key| {
        fields
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
    };
    if text("target_origin").is_some() || text("target_url").is_some() {
        return None;
    }
    if text("intent") != Some(INSPECT_INTENT) || !surface_clean(fields) {
        return None;
    }
    let tier = grant_tier(category_for(INSPECT_INTENT)?, risks)?;
    Some((hex_text(intent, "driver_identity_hash")?, tier))
}

/// The hex digest `intent` names under `key`.
fn hex_text<'a>(intent: &'a Value, key: &str) -> Option<&'a str> {
    intent
        .get(key)
        .and_then(Value::as_str)
        .filter(|hash| !hash.is_empty() && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Whether the approval gate saved an allow under any site selector of `driver`, or, given the
/// harness `session`, under a `session-site` selector bound to that session
/// (`browser_site_grant::site_selector`) or one that opens the gate on the user's own browser. An unreadable store reads as none, so the hook's review
/// stands.
fn driver_granted(guard_home: &Path, harness: &str, driver: &str, session: Option<&str>) -> bool {
    let Ok(Some(connection)) = open_read_only_cached(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    let prefixes = match session {
        Some(session) => vec![
            format!("{SELECTOR_PREFIX}{driver}:session:{session}:site:"),
            // An open gate on the user's own browser: a durable site grant may cover the page.
            format!("{SELECTOR_PREFIX}{driver}:own:session:{session}"),
            format!("{SELECTOR_PREFIX}{driver}:own:always"),
        ],
        None => vec![format!("{SELECTOR_PREFIX}{driver}:")],
    };
    prefixes
        .iter()
        .any(|prefix| allow_saved(&connection, harness, prefix))
}

fn allow_saved(connection: &rusqlite::Connection, harness: &str, prefix: &str) -> bool {
    connection
        .query_row(
            "select 1 from policy_decisions where harness in (?1, '*') and scope = 'artifact' \
             and action = 'allow' and source = 'approval-gate' \
             and substr(artifact_id, 1, length(?2)) = ?2 limit 1",
            params![harness, prefix],
            |_| Ok(()),
        )
        .optional()
        .is_ok_and(|row| row.is_some())
}

/// `result` passed on to the relay, which decides the call.
pub(crate) fn deferred(result: &Object) -> Object {
    let mut allowed = result.clone();
    for key in ["decision", "minimum_action", "policy_action"] {
        allowed.insert(key.to_owned(), json!("allow"));
    }
    allowed.insert("reason_code".to_owned(), json!(RELAY_REASON_CODE));
    allowed.insert("reason".to_owned(), json!(RELAY_REASON));
    allowed
}

#[cfg(test)]
#[path = "hook_direct_site_grant_relay_tests.rs"]
mod tests;
