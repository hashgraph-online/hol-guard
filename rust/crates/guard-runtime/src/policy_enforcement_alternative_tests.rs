use super::super::alternative::RENAME_APART;
use super::*;

const RENAME: &str = "*** Begin Patch\n*** Update File: services/thumbs.toml\n\
*** Move to: services/previews.toml\n@@\n-name = \"thumbs\"\n+name = \"previews\"\n*** End Patch";
const PLAIN: &str = "*** Begin Patch\n*** Update File: services/thumbs.toml\n@@\n\
-name = \"thumbs\"\n+name = \"previews\"\n+note = \"*** Move to: elsewhere\"\n*** End Patch";

fn patch(key: &str, text: &str) -> Value {
    json!({"tool_name": "apply_patch", "tool_input": {key: text}})
}

fn stopped(reason_code: &str) -> PreToolResultV1 {
    let mut result = generic_result("review");
    result.action.action_type = PreToolActionTypeV1::FileWrite;
    result.action.operation = PreToolOperationV1::Write;
    result.reason_code = reason_code.into();
    result.reason = "original text.".into();
    result
}

/// The installed policy and the native check each stop a patch that renames.
/// Both texts say how to go on, and neither verdict moves.
#[test]
fn a_stopped_rename_patch_says_to_rename_the_file_first() {
    let mut persistence = policy("allow");
    persistence
        .risk_actions
        .insert("persistence".into(), "require-reapproval".into());
    let mut held = stopped("native_test");
    held.action.action_type = PreToolActionTypeV1::ProcessService;
    let held = apply_pre_tool_policy(&snapshot(persistence), &patch("command", RENAME), held);
    let held = held.unwrap();
    assert_eq!(held.reason_code, "native_policy_reapproval_required");
    assert_eq!(held.minimum_action, "require-reapproval");
    assert_eq!(held.decision, "deny");
    assert!(held.reason.contains("persistence setting. This patch"));
    assert!(held.reason.ends_with(RENAME_APART));

    for key in ["command", "input", "patch"] {
        for code in [
            "native_command_extension_evaluation_failed",
            "native_command_review_required",
        ] {
            let before = stopped(code);
            let after = apply_pre_tool_policy(
                &snapshot(policy("allow")),
                &patch(key, RENAME),
                before.clone(),
            )
            .unwrap();
            assert!(after.reason.ends_with(RENAME_APART), "{key} {code}");
            assert_eq!(after.reason_code, before.reason_code);
            assert_eq!(after.minimum_action, before.minimum_action);
            assert_eq!(after.decision, "deny");
        }
    }
}

/// The advice is for a rename line of a patch, not for the same words in a
/// file's content or in a shell command, and not for another kind of stop.
#[test]
fn other_stopped_actions_keep_their_text() {
    let shell = json!({"tool_name": "Bash", "tool_input": {"command": RENAME}});
    let after_the_end = format!("{PLAIN}\n*** Move to: elsewhere\n");
    for (payload, code) in [
        (
            patch("command", &after_the_end),
            "native_command_extension_evaluation_failed",
        ),
        (
            patch("command", PLAIN),
            "native_command_extension_evaluation_failed",
        ),
        (shell, "native_command_extension_evaluation_failed"),
        (patch("command", RENAME), "native_test"),
    ] {
        let result =
            apply_pre_tool_policy(&snapshot(policy("allow")), &payload, stopped(code)).unwrap();
        assert_eq!(result.reason, "original text.", "{payload}");
    }
    let raised = apply_pre_tool_policy(
        &snapshot(policy("block")),
        &patch("command", RENAME),
        stopped("native_test"),
    )
    .unwrap();
    assert!(!raised.reason.contains("Move to"), "{}", raised.reason);
}
