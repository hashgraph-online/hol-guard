use super::*;

fn answer(action: &str, reason: &str) -> PreToolResultV1 {
    let mut result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        "zcode",
        "PreToolUse",
        &serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "true"}}),
        None,
        None,
        None,
        None,
    );
    result.minimum_action = action.into();
    result.policy_action = action.into();
    result.decision = if action == "allow" { "allow" } else { "deny" }.into();
    result.reason_code = reason.into();
    result.explicitly_benign = action == "allow";
    result
}

/// A command whose only redirect copies a descriptor.
fn descriptor_copy(respelled_copy: bool) -> RedirectProjection {
    RedirectProjection {
        command: "pnpm test".into(),
        writes_file: false,
        bounded_writes: false,
        git_chain: None,
        scratch_writes: false,
        init_chain: false,
        written: Vec::new(),
        saved: Vec::new(),
        inert_sinks: true,
        respelled_copy,
        reads_input: false,
        sink_log: false,
        windows_log: false,
    }
}

#[test]
fn a_sandbox_route_of_respelled_text_gives_way_to_the_written_command() {
    for reason in [
        "native_workspace_containment_required",
        "native_pytest_readonly_containment_required",
        "native_package_test_readonly_containment_required",
    ] {
        for raw in [
            answer("review", "native_command_review_required"),
            answer("sandbox-required", "native_workspace_containment_required"),
        ] {
            let joined = join(
                answer("sandbox-required", reason),
                raw.clone(),
                &descriptor_copy(true),
                None,
            );
            assert_eq!(joined.minimum_action, raw.minimum_action, "{reason}");
            assert_eq!(joined.reason_code, raw.reason_code, "{reason}");
        }
    }
}

#[test]
fn a_plain_descriptor_copy_keeps_the_sandbox_route() {
    let reason = "native_workspace_containment_required";
    let joined = join(
        answer("sandbox-required", reason),
        answer("review", "native_command_review_required"),
        &descriptor_copy(false),
        None,
    );
    assert_eq!(joined.minimum_action, "sandbox-required");
    assert_eq!(joined.reason_code, reason);
}

#[test]
fn a_read_only_answer_of_respelled_text_stands() {
    let joined = join(
        answer("allow", "native_exact_safe_command"),
        answer("review", "native_command_review_required"),
        &descriptor_copy(true),
        None,
    );
    assert_eq!(joined.minimum_action, "allow");
}
