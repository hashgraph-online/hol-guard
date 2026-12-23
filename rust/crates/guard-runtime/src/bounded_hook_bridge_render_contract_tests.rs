use super::{parsed, text, vectors};
use crate::bounded_hook_bridge_render::{canonical_event_token, daemon_response_to_native};

#[test]
fn daemon_answers_keep_the_legacy_render_bytes_and_other_exit_codes() {
    for case in vectors("render") {
        let response = parsed(&text(&case, "response"));
        let harness = text(&case, "harness");
        let event = text(&case, "event");
        let rendered =
            daemon_response_to_native(response.as_dict().unwrap(), &harness, &event, false, None)
                .unwrap_or_else(|| panic!("could not render {case}"));
        assert_eq!(rendered.stdout, text(&case, "stdout"), "{case}");
        assert_eq!(rendered.stderr, text(&case, "stderr"), "{case}");
        // OpenCode PreToolUse follows the CLI status contract tested below.
        if harness != "opencode" || canonical_event_token(&event).as_deref() != Some("PreToolUse") {
            assert_eq!(
                i64::from(rendered.exit_code),
                case["exit_code"].as_i64().unwrap(),
                "{case}"
            );
        }
    }
}

#[test]
fn opencode_pre_tool_verdicts_use_the_cli_exit_status() {
    for (action, decision, expected) in [
        ("allow", "allow", 0),
        ("review", "ask", 1),
        ("block", "deny", 1),
    ] {
        for response in [
            serde_json::json!({"policy_action": action}),
            serde_json::json!({"policy_action": action, "decision": decision}),
        ] {
            let response = parsed(&response.to_string());
            let rendered = daemon_response_to_native(
                response.as_dict().unwrap(),
                "opencode",
                "PreToolUse",
                false,
                None,
            )
            .unwrap();
            assert_eq!(rendered.exit_code, expected, "{action}");
        }
    }
}

#[test]
fn opencode_nested_pre_tool_decisions_use_the_cli_exit_status() {
    for (decision, expected) in [("allow", 0), ("ask", 1), ("deny", 1)] {
        let response = serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
                "permissionDecisionReason": "Example policy decision."
            }
        });
        let answer = parsed(&response.to_string());
        let rendered = daemon_response_to_native(
            answer.as_dict().unwrap(),
            "opencode",
            "PreToolUse",
            false,
            None,
        )
        .unwrap();
        assert_eq!(rendered.exit_code, expected, "{decision}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&rendered.stdout).unwrap(),
            response,
            "{decision}"
        );
        assert_eq!(rendered.stderr, "", "{decision}");
    }
}
