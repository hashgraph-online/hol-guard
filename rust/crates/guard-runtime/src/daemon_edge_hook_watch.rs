//! Whether a tool call goes on although the daemon could not review it.
//!
//! In Watch Guard only records what an app does, so a reviewed call goes on
//! whatever the review found, and a hook bridge whose daemon never answered
//! lets the call go on too (`hook_watch_posture`). A daemon that answers, but
//! only to say it is still starting or ran out of time, reached no verdict
//! either. A refusal there stops an app Guard was told not to stop, and the
//! agent spends its next turns on retries.

use std::path::Path;

use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_command::harness_identity::canonical_harness_id;
use guard_command::supply_chain_package_eval::ConfigLoaderApi;
use serde_json::{json, Map, Value};

use super::envelopes::STARTUP_TRANSIENT_CODES;
use super::{payload_reference, reply_event};
use crate::guard_config_harness::effective_map;
use crate::hook_fail_closed_envelopes::{contract, event_kind};
use crate::hook_watch_posture::harness_in_watch;
use crate::package_authority_config::ResidentConfigLoader;

/// The apps whose hook reads an empty answer as "no opinion", which leaves
/// the call to the app's own permission flow. The others keep the refusal.
const EMPTY_ANSWER_GOES_ON: [&str; 2] = ["claude-code", "codex"];

/// `refused`, or no opinion when Guard only watches `harness` and `code` says
/// the daemon did not get to review the call. An answer that already lets a
/// recovery command run stays as it is.
pub(super) fn unless_watched(
    guard_home: &Path,
    harness: &str,
    payload: &Map<String, Value>,
    code: &str,
    refused: Value,
) -> Value {
    let runs = refused["hookSpecificOutput"]["permissionDecision"] == "allow";
    if !runs
        && goes_on(guard_home, harness, &reply_event(payload), code)
        && !may_be_held(harness, payload)
    {
        json!({})
    } else {
        refused
    }
}

/// Whether the call `event` of `harness` goes on after the daemon failed to
/// review it for the reason `code`.
///
/// Only a reason that says "not yet" qualifies. A lasting fault, such as a
/// Guard home mismatch, is refused in Watch as well, and so is a prompt.
fn goes_on(guard_home: &Path, harness: &str, event: &str, code: &str) -> bool {
    let harness = canonical_harness_id(harness).unwrap_or(harness);
    if !EMPTY_ANSWER_GOES_ON.contains(&harness) || !STARTUP_TRANSIENT_CODES.contains(&code) {
        return false;
    }
    matches!(
        event_kind(contract(), event).as_str(),
        "pre_tool" | "permission"
    ) && harness_in_watch(guard_home, harness)
        && set_to_watch(guard_home, harness)
}

/// Whether a Stop or a Pause of the browser may hold this call. Both are the
/// user's own order and hold in Watch too, but only a review looks them up. A
/// payload that is not in the request names no tool, so it may be one as well.
fn may_be_held(harness: &str, payload: &Map<String, Value>) -> bool {
    payload_reference(payload) != Ok(None)
        || hook_browser_mcp_call(harness, &Value::Object(payload.clone())).is_some()
}

/// Whether the current settings put `harness` in Watch. The signed posture
/// alone is not enough while a daemon runs: when the user turns protection
/// back on, it still names Watch until the new policy is published, and that
/// publish is one of the reasons a call goes unreviewed.
fn set_to_watch(guard_home: &Path, harness: &str) -> bool {
    let Ok(config) = ResidentConfigLoader.load_guard_config(guard_home, None, false) else {
        return false;
    };
    let postures = config.harness_postures.unwrap_or_default();
    effective_map(&config.protection_posture, &postures)
        .get(harness)
        .is_some_and(|posture| posture == "watch")
}

#[cfg(test)]
#[path = "daemon_edge_hook_watch_tests.rs"]
mod tests;
