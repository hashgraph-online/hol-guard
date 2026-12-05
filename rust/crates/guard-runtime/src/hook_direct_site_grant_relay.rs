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
//! - the call is a routine inspection with no target, no shared-profile risk and a clean surface;
//! - every launch the harness declares for the server is this runtime's own `mcp-relay`
//!   (`policy_enforcement_browser_launch.rs`), so the relay is on the call's path, and each relay
//!   decides with the Guard home whose grants the hook read;
//! - the approval gate saved a site grant for the call's driver.
//!
//! Leaving a call to the relay grants nothing: the relay applies its full policy, so a page no
//! grant covers, or a site the user blocked, is still reviewed or blocked there.

use std::path::Path;

use guard_command::hook_responses::Object;
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Map, Value};

use super::super::review_request::browser::HookLaunch;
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
    "Guard's relay checks the open page against your site approvals before this browser read runs.";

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
    let Some(driver) = untargeted_read(intent, risks) else {
        return false;
    };
    let event = payload
        .get("hook_event_name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_EVENT);
    let relayed = crate::policy_enforcement::hook_launch_relayed(
        &Value::Object(payload.clone()),
        harness,
        event,
        launch.workspace.filter(|cwd| !cwd.is_empty()),
        launch.home_dir.filter(|home| !home.is_empty()),
        Path::new(guard_home),
    );
    relayed && driver_granted(Path::new(guard_home), harness, driver)
}

/// The driver identity hash of a routine read that names no target, or `None` for any other call.
pub(super) fn untargeted_read<'a>(intent: &'a Value, risks: &[String]) -> Option<&'a str> {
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
    let category = category_for(INSPECT_INTENT)?;
    if grant_tier(category, risks) != Some(GrantTier::Routine) {
        return None;
    }
    text("driver_identity_hash").filter(|hash| hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Whether the approval gate saved an allow under any site selector of `driver`. An unreadable
/// store reads as none, so the hook's review stands.
fn driver_granted(guard_home: &Path, harness: &str, driver: &str) -> bool {
    let Ok(Some(connection)) = open_read_only_cached(&guard_home.join(STORE_FILE_NAME)) else {
        return false;
    };
    let prefix = format!("{SELECTOR_PREFIX}{driver}:");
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
