//! Early worker routes for hooks the daemon passes to its library.

use serde_json::{Map, Value};

use crate::claude_hook_bridge_render::py_strip;
use crate::hook_direct::lifecycle::passthrough_permission_response;

pub(crate) const FEATURE: &str = "hook-worker-route-v1";
pub(crate) const CONTINUATION_FEATURE: &str = "hook-worker-continuation-v1";
pub(crate) const QUESTION: &str = "claude_question";
pub(crate) const REVIEW_WITHOUT_CLAIM: &str = "review_without_claim";
pub(crate) const DEFAULT: &str = "hook_review";
pub(crate) const ACCEPT_FAILURE: &str = "accept_worker_failure";
pub(crate) const FAILED: &str = "worker_failed";

/// Only the daemon can negotiate the compact marker. Earlier daemons
/// need the full refusal, including when the worker cannot reach a resident.
pub(crate) fn failure_plan() -> Value {
    use serde_json::json;
    json!({
        "route": [ACCEPT_FAILURE, [true], "marker", "legacy"],
        "marker": {(FAILED): true},
        "legacy": crate::hook_fail_closed_envelopes::contract()["library_refusals"]["review"],
    })
}

const PERMISSION: &str = "permission_passthrough";
const CURSOR: &str = "cursor_pretool";

/// A question can have reached the store even when its answer was lost.
/// The direct resident and compatibility worker must take the same path.
pub(crate) fn after_lifecycle(route: &'static str) -> &'static str {
    match route {
        QUESTION => REVIEW_WITHOUT_CLAIM,
        _ => DEFAULT,
    }
}

pub(crate) fn delivery_plan() -> Value {
    use serde_json::json;
    json!({
        (DEFAULT): {"call": "review", "claim": true},
        (REVIEW_WITHOUT_CLAIM): {"call": "review", "claim": false, "continuation": true},
        (CURSOR): {"call": "cursor", "claim": true},
        (PERMISSION): {"call": "permission", "next": after_lifecycle(PERMISSION)},
        (QUESTION): {
            "call": "question",
            "next": after_lifecycle(QUESTION),
            "after_loss": after_lifecycle(QUESTION)
        },
    })
}

pub(crate) fn select(harness: &str, event: &str, payload: &Map<String, Value>) -> &'static str {
    project(harness, event, payload).0
}

/// Only a stateless permission prompt can settle from routing metadata.
/// Questions and notices still need the resident's transaction.
pub(crate) fn project(
    harness: &str,
    event: &str,
    payload: &Map<String, Value>,
) -> (&'static str, Option<Value>) {
    let harness = py_strip(harness).to_lowercase().replace('_', "-");
    if harness == "claude-code"
        && py_strip(event).to_lowercase().replace('_', "") == "posttooluse"
        && payload
            .get("tool_name")
            .and_then(Value::as_str)
            .is_some_and(|tool| py_strip(tool).to_lowercase() == "askuserquestion")
    {
        return (QUESTION, None);
    }
    if let Some(response) = passthrough_permission_response(&harness, event) {
        return (PERMISSION, Some(response));
    }
    if harness == "cursor" && event == "PreToolUse" {
        return (CURSOR, None);
    }
    (DEFAULT, None)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn question_continuation_cannot_replay_or_claim() {
        let plan = delivery_plan();
        let next = plan[QUESTION]["next"].as_str().unwrap();
        assert_eq!(next, REVIEW_WITHOUT_CLAIM);
        assert_eq!(plan[QUESTION]["after_loss"], next);
        for route in [DEFAULT, CURSOR, PERMISSION, REVIEW_WITHOUT_CLAIM] {
            assert!(plan[route].get("after_loss").is_none());
        }
        assert_eq!(plan[next]["call"], "review");
        assert_eq!(plan[next]["claim"], false);
        assert_eq!(plan[next]["continuation"], true);
        assert_eq!(plan[PERMISSION]["next"], DEFAULT);
        assert_eq!(plan[DEFAULT]["claim"], true);
    }

    #[test]
    fn routes_only_the_matching_harness_and_lifecycle_event() {
        let question = json!({ "tool_name": " AskUserQuestion " });
        let payload = question.as_object().unwrap();
        assert_eq!(
            select(" Claude_Code ", "PostToolUse", payload),
            "claude_question"
        );
        assert_eq!(select("codex", "PostToolUse", payload), "hook_review");
        assert_eq!(select("claude-code", "PreToolUse", payload), "hook_review");
        assert_eq!(select("cursor", "PreToolUse", payload), "cursor_pretool");
        assert_eq!(select("cursor", "PostToolUse", payload), "hook_review");
        assert_eq!(
            select("copilot", "copilotPermissionRequest", payload),
            "permission_passthrough"
        );
        assert_eq!(
            select("codex", "copilotPermissionRequest", payload),
            "hook_review"
        );
        assert_eq!(
            select("codex", "PermissionRequest", payload),
            "permission_passthrough"
        );
        assert_eq!(
            select("claude-code", "PermissionRequest", payload),
            "hook_review"
        );
    }
}
