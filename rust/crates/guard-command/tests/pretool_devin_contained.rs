//! Devin's `PreToolUse` hook applies an `updatedInput` on an allow for its
//! `exec` tool, so a call the box can run becomes a box requirement the edge
//! rewrites, as it does for Claude Code (ADR 0028).
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::{json, Value};

fn devin(payload: Value) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "devin",
        "PreToolUse",
        &payload,
        None,
        None,
        Some("/home/tester"),
        Some("/home/tester/project"),
    )
}

#[test]
fn a_devin_exec_call_the_box_runs_becomes_a_box_requirement() {
    let result = devin(json!({"tool_name": "exec", "tool_input": {"command": "pytest -q"}}));
    if guard_command::pretool::workspace_sandbox_available() {
        assert_eq!(
            result.reason_code,
            "native_pytest_readonly_containment_required"
        );
        assert_eq!(result.minimum_action, "sandbox-required");
    } else {
        assert_ne!(result.minimum_action, "sandbox-required");
    }
}

#[test]
fn kimi_keeps_its_review_because_it_never_applies_a_rewritten_input() {
    let result = evaluate_pre_tool_envelope_with_context(
        "kimi",
        "PreToolUse",
        &json!({"tool_name": "Shell", "tool_input": {"command": "pytest -q"}}),
        None,
        None,
        Some("/home/tester"),
        Some("/home/tester/project"),
    );
    assert_ne!(result.minimum_action, "sandbox-required");
}
