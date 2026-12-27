//! OpenCode reaches the workspace box only through Guard's plugin, which
//! marks a `bash` call whose command it replaces. These start from the real
//! command verdict, not a hand-built containment receipt.
use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::{json, Value};

fn opencode(payload: Value) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "opencode",
        "PreToolUse",
        &payload,
        None,
        None,
        Some("/home/tester"),
        Some("/home/tester/project"),
    )
}

#[test]
fn only_a_plugin_marked_opencode_call_becomes_a_box_requirement() {
    let call = |extra: Value| {
        let mut payload = json!({"tool_name":"bash","tool_input":{"command":"pytest -q"}});
        if let (Some(fields), Value::Object(extra)) = (payload.as_object_mut(), extra) {
            fields.extend(extra);
        }
        opencode(payload)
    };
    // A plugin from an older release sets no mark and runs the original
    // command, so the call keeps its review.
    let unmarked = call(json!({}));
    assert_ne!(
        unmarked.reason_code,
        "native_pytest_readonly_containment_required"
    );
    assert_ne!(unmarked.minimum_action, "sandbox-required");
    let marked = call(json!({"guard_applies_updated_input": true}));
    let receipt = call(json!({"guard_containment_receipt_only": true}));
    if guard_command::pretool::workspace_sandbox_available() {
        for result in [&marked, &receipt] {
            assert_eq!(
                result.reason_code,
                "native_pytest_readonly_containment_required"
            );
            assert_eq!(result.minimum_action, "sandbox-required");
        }
    }
    // A mark that is not a plain `true` routes nothing.
    let spoofed = call(json!({"guard_applies_updated_input": "true"}));
    assert_ne!(spoofed.minimum_action, "sandbox-required");
}

#[test]
fn a_marked_opencode_call_for_another_shell_tool_keeps_its_review() {
    // The plugin marks every tool it intercepts, but only `bash` has a
    // contained command the edge can deliver.
    for tool in ["shell", "sh", "zsh", "terminal"] {
        let result = opencode(json!({
            "tool_name": tool,
            "tool_input": {"command": "pytest -q"},
            "guard_applies_updated_input": true,
        }));
        assert_ne!(result.minimum_action, "sandbox-required", "{tool}");
    }
}
