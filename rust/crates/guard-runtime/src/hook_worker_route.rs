//! Early worker routes for hooks the daemon passes to its library.

use serde_json::{Map, Value};

use crate::claude_hook_bridge_render::py_strip;
use crate::hook_direct::lifecycle::is_passthrough_permission;

pub(crate) const FEATURE: &str = "hook-worker-route-v1";
pub(crate) const DEFAULT: &str = "hook_review";

pub(crate) fn select(harness: &str, event: &str, payload: &Map<String, Value>) -> &'static str {
    let harness = py_strip(harness).to_lowercase().replace('_', "-");
    if harness == "claude-code"
        && py_strip(event).to_lowercase().replace('_', "") == "posttooluse"
        && payload
            .get("tool_name")
            .and_then(Value::as_str)
            .is_some_and(|tool| py_strip(tool).to_lowercase() == "askuserquestion")
    {
        return "claude_question";
    }
    if is_passthrough_permission(&harness, event) {
        return "permission_passthrough";
    }
    if harness == "cursor" && event == "PreToolUse" {
        return "cursor_pretool";
    }
    DEFAULT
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
