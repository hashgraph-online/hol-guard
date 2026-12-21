//! Early worker routes for hooks the daemon passes to its library.

use serde_json::{Map, Value};

use crate::claude_hook_bridge_render::py_strip;
use crate::hook_direct::lifecycle::passthrough_permission_response;

pub(crate) const FEATURE: &str = "hook-worker-route-v1";
pub(crate) const CONTINUATION_FEATURE: &str = "hook-worker-continuation-v1";
pub(crate) const QUESTION: &str = "claude_question";
pub(crate) const REVIEW_WITHOUT_CLAIM: &str = "review_without_claim";
pub(crate) const DEFAULT: &str = "hook_review";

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
        return ("permission_passthrough", Some(response));
    }
    if harness == "cursor" && event == "PreToolUse" {
        return ("cursor_pretool", None);
    }
    (DEFAULT, None)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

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
