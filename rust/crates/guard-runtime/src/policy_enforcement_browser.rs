//! BP-T163: a browser MCP call that reaches the hook without the relay gets the browser decision.
//!
//! The relay decides a browser MCP call through the driver profiles and the shipped browser
//! policy, which let routine page work (navigate, read, click, scroll, screenshot) run with no
//! card. A harness that calls the same tool through its hook instead sent it to the generic
//! unreviewed-MCP-tool review, so a snapshot of a local page asked for approval on one route and
//! not on the other. [`routine_browser_call`] asks the same profile and policy
//! (`guard_command::hook_adapter_browser::hook_browser_routine`); the caller then lifts only the
//! generic MCP review. A user's block setting, a custom tool setting, a sensitive target and
//! every other floor still apply.

use guard_command::hook_adapter_browser::hook_browser_routine;
use guard_command::hook_adapter_envelope::EnvelopeRequest;
use guard_command::hook_adapter_paths::PathEnv;
use guard_command::hook_adapter_value::parse_python_json;
use guard_contracts::PreToolResultV1;
use serde_json::Value;

/// The reason code a hook browser call the shipped browser policy allows is reported with.
pub(super) const BROWSER_ROUTINE_REASON: &str = "native_browser_routine";
const BROWSER_ROUTINE_TEXT: &str =
    "A driver profile classified this browser call as routine page work, and Guard's browser policy runs it without a review.";

/// Whether `payload` is a routine browser MCP call the shipped browser policy allows. A payload
/// the hook adapter cannot read is not.
pub(super) fn routine_browser_call(payload: &Value, harness: &str, event: &str) -> bool {
    let Ok(parsed) = parse_python_json(&payload.to_string()) else {
        return false;
    };
    let Some(map) = parsed.as_map() else {
        return false;
    };
    let request = EnvelopeRequest {
        harness,
        event_name: event,
        payload: map,
        workspace: None,
        home_dir: None,
        devin_project_dir: None,
        env: PathEnv::default(),
    };
    hook_browser_routine(&request).unwrap_or(false)
}

/// Whether the native result is the generic MCP review (or an allow) that a routine browser call
/// replaces. Any other native finding keeps its own decision.
pub(super) fn liftable(result: &PreToolResultV1) -> bool {
    result.minimum_action == "allow"
        || (result.minimum_action == "review" && result.reason_code == "native_mcp_tool_review")
}

/// Record the browser decision on `result`.
pub(super) fn lift(result: &mut PreToolResultV1) {
    result.minimum_action = "allow".into();
    result.policy_action = "allow".into();
    result.decision = "allow".into();
    result.explicitly_benign = true;
    result.reason_code = BROWSER_ROUTINE_REASON.into();
    result.reason = BROWSER_ROUTINE_TEXT.into();
}
