use super::*;

fn result_request(tool: &str) -> NativeHookRequestV1 {
    let mut request = post_request(json!({
        "hook_event_name": "PostToolUse",
        "tool_name": tool,
        "tool_input": {"op": "list"},
        "tool_response": [{"type": "text", "text": "Check the package documentation.\n".repeat(900)}]
    }));
    request.harness = "omp".into();
    request
}

#[test]
fn large_task_results_keep_the_same_policy_after_decryption() {
    for tool in ["todo", "todo_write", "wait", "task"] {
        let request = result_request(tool);
        for kind in [
            GuardHookPayloadKindV2::Inline,
            GuardHookPayloadKindV2::EncryptedPayloadRef,
        ] {
            let result = apply_post_tool_policy(
                &snapshot(policy("allow")),
                &request,
                kind,
                guard_hook_core::review_post_tool(&request),
            )
            .unwrap();
            assert_eq!(result.decision, "allow", "{tool}: {}", result.reason_code);
        }
    }
}

#[test]
fn large_task_results_require_complete_scan_and_bounded_input() {
    for case in [
        "secret", "summary", "digest", "command", "alias", "policy", "unknown",
    ] {
        let mut request = result_request("todo");
        let mut effective = policy("allow");
        match case {
            "secret" => {
                request.payload["tool_response"][0]["text"] = json!(format!(
                    "{}ghp_{}\n",
                    "Task completed.\n".repeat(1800),
                    "A".repeat(36)
                ))
            }
            "summary" => {
                request.payload["tool_response_summary"] = json!({"excerpt_truncated":true})
            }
            "command" => request.payload["tool_input"]["command"] = json!("run something"),
            "alias" => request.payload["toolName"] = json!("bash"),
            "policy" => effective.default_action = "block".into(),
            "unknown" => request.payload["tool_name"] = json!("other"),
            _ => {}
        }
        let mut scan = guard_hook_core::review_post_tool(&request);
        if case == "digest" {
            scan.reviewed_output_sha256 = Some("0".repeat(64));
        }
        let result = apply_post_tool_policy(
            &snapshot(effective),
            &request,
            GuardHookPayloadKindV2::EncryptedPayloadRef,
            scan,
        );
        assert!(!matches!(result, Ok(r) if r.decision == "allow"), "{case}");
    }
}
