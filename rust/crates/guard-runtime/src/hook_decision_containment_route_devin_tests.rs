//! Devin's route to the sink (ADR 0028): its `PreToolUse` hook applies an
//! `updatedInput` on an allow, and it sends shell work as `exec`.

use guard_contracts::ContainmentSinkInputsV1;

use super::containment_sink;

fn inputs(platform: &str, harness: &str, tool_name: &str) -> ContainmentSinkInputsV1 {
    ContainmentSinkInputsV1 {
        harness: harness.to_owned(),
        platform: platform.to_owned(),
        bridge: false,
        receipt_only: false,
        event_name: Some("PreToolUse".to_owned()),
        tool_name: Some(tool_name.to_owned()),
        command_is_text: true,
        decision: Some("deny".to_owned()),
        policy_action: Some("sandbox-required".to_owned()),
        reason_code: Some("native_workspace_containment_required".to_owned()),
        required_execution_profile: Some("workspace-contained-v1".to_owned()),
        observe_mode: false,
    }
}

fn answer(inputs: &ContainmentSinkInputsV1) -> (Option<String>, Option<String>) {
    let sink = containment_sink(inputs).expect("a well-formed query");
    (sink.profile, sink.kept_because)
}

#[test]
fn devin_exec_is_routed_by_its_own_hook_and_never_on_windows() {
    for platform in ["macos", "linux"] {
        assert_eq!(
            answer(&inputs(platform, "devin", "exec")).0.as_deref(),
            Some("workspace-contained-v1"),
            "{platform}"
        );
    }
    assert_eq!(
        answer(&inputs("windows", "devin", "exec")).1.as_deref(),
        Some("platform_has_no_sink")
    );
}

#[test]
fn exec_is_a_shell_tool_for_devin_alone() {
    for tool in ["edit_file", "grep", "Exec"] {
        assert_eq!(
            answer(&inputs("macos", "devin", tool)).1.as_deref(),
            Some("not_shell_call"),
            "{tool}"
        );
    }
    for harness in ["claude-code", "grok", "qoder", "zcode"] {
        assert_eq!(
            answer(&inputs("macos", harness, "exec")).1.as_deref(),
            Some("not_shell_call"),
            "{harness}"
        );
    }
    // Kimi denies or allows but never applies a rewritten input, so its
    // requirement keeps the receipt.
    assert_eq!(
        answer(&inputs("macos", "kimi", "exec")).1.as_deref(),
        Some("harness_not_routed")
    );
}
