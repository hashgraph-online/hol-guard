use serde_json::{Map, Value};

/// A resident that could not answer leaves the action blocked, and the text
/// tells the agent to retry the same action instead of rewriting a command
/// that did nothing wrong.
#[test]
fn an_unavailable_resident_asks_for_one_retry_of_the_same_action() {
    for harness in ["codex", "claude-code"] {
        let rendered = super::response(harness, "PreToolUse", false, &Map::new())
            .expect("the fallback renders");
        let output = &rendered["hookSpecificOutput"];
        assert_eq!(
            output["permissionDecision"], "deny",
            "{harness}: {rendered}"
        );
        assert_eq!(
            output["permissionDecisionReason"],
            super::UNAVAILABLE_REASON,
            "{harness}: {rendered}"
        );
        assert_eq!(rendered["policy_action"], "block", "{harness}: {rendered}");
        let reason = output["permissionDecisionReason"]
            .as_str()
            .unwrap_or_default();
        assert!(
            reason.contains("Retry the same action once."),
            "{harness}: {reason}"
        );
        assert!(
            !reason.contains("could not identify this hook event safely"),
            "{harness}: {reason}"
        );
    }
}

/// After a tool has run there is nothing to retry: the post-tool fallback
/// carries no reason text at all, so the retry hint cannot reach the agent
/// and invite it to run a finished command again.
#[test]
fn a_post_tool_fallback_never_asks_to_retry_the_action() {
    for harness in ["codex", "claude-code"] {
        for event in ["PostToolUse", "PostToolUseFailure"] {
            let rendered =
                super::response(harness, event, false, &Map::new()).expect("the fallback renders");
            assert!(
                !rendered.to_string().contains("Retry"),
                "{harness} {event}: {rendered}"
            );
            assert_eq!(
                rendered["continue"],
                Value::Bool(true),
                "{harness} {event}: {rendered}"
            );
            assert_eq!(
                rendered["policy_action"], "allow",
                "{harness} {event}: {rendered}"
            );
        }
    }
}
