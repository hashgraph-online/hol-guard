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

use super::envelopes::{refusal, STARTUP_TRANSIENT_CODES};
use super::payload_reference;
use crate::codex_hook_bridge::recovery::daemon_recovery;
use crate::guard_config_harness::effective_map;
use crate::hook_payload_facts_op::names_only_tool_calls;
use crate::hook_policy_admission_op::clears_by_waiting;
use crate::hook_watch_posture::harness_in_watch;
use crate::package_authority_config::ResidentConfigLoader;

/// The apps whose hook reads an empty answer as "no opinion", which leaves
/// the call to the app's own permission flow. The others keep the refusal.
const EMPTY_ANSWER_GOES_ON: [&str; 2] = ["claude-code", "codex"];

/// `refused`, or no opinion when Guard only watches `harness` and `code` says
/// the daemon did not get to review the call. A recovery command keeps its
/// answer: Claude Code's already allows or explains it, and Codex's bridge
/// looks for the refusal's code before it lets the command run.
pub(super) fn unless_watched(
    guard_home: &Path,
    harness: &str,
    payload: &Map<String, Value>,
    (code, refused): (&str, Value),
) -> Value {
    if goes_on(guard_home, harness, code)
        && names_only_tool_calls(payload)
        && !may_be_held(harness, payload)
        && !is_recovery(payload)
    {
        json!({})
    } else {
        refused
    }
}

/// The code of `refused`, or none when the policy publisher failed with an
/// error that waiting is not known to clear. Its faults share one code, and in
/// Watch the refusal is the only place that names a lasting one.
pub(super) fn passing_code(refused: &Value) -> &str {
    let passes = refused["policy_failure"]
        .as_object()
        .is_none_or(clears_by_waiting);
    refusal(refused)
        .filter(|_| passes)
        .map_or("", |(_, code)| code)
}

/// Whether `payload` runs one of Guard's own recovery commands.
fn is_recovery(payload: &Map<String, Value>) -> bool {
    serde_json::to_string(payload).map_or(true, |data| daemon_recovery(&data).is_some())
}

/// Whether a tool call of `harness` goes on after the daemon failed to review
/// it for the reason `code`.
///
/// Only a reason that says "not yet" qualifies. A lasting fault, such as a
/// Guard home mismatch, is refused in Watch as well.
fn goes_on(guard_home: &Path, harness: &str, code: &str) -> bool {
    let harness = canonical_harness_id(harness).unwrap_or(harness);
    if !EMPTY_ANSWER_GOES_ON.contains(&harness) || !STARTUP_TRANSIENT_CODES.contains(&code) {
        return false;
    }
    harness_in_watch(guard_home, harness) && set_to_watch(guard_home, harness)
}

/// Whether a Stop or a Pause of the browser may hold this call. Both are the
/// user's own order and hold in Watch too, but only a review looks them up. A
/// payload that is not in the request, or that does not say which tool gets
/// which input, may be one as well.
fn may_be_held(harness: &str, payload: &Map<String, Value>) -> bool {
    payload_reference(payload) != Ok(None)
        || !names_its_call(payload)
        || hook_browser_mcp_call(harness, &Value::Object(payload.clone())).is_some()
}

/// Whether `payload` names a tool, and gives it an object as its input where
/// it gives it one. The browser check answers "no browser" for anything else.
fn names_its_call(payload: &Map<String, Value>) -> bool {
    let given = |keys: [&'static str; 2]| keys.into_iter().filter_map(|key| payload.get(key));
    let named = |name: &Value| name.as_str().is_some_and(|name| !name.trim().is_empty());
    given(["tool_name", "toolName"]).next().is_some()
        && given(["tool_name", "toolName"]).all(named)
        && given(["tool_input", "toolInput"]).all(Value::is_object)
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
