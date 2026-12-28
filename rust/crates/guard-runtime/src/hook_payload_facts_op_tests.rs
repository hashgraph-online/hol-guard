use super::*;
use serde_json::json;

#[test]
fn event_aliases_are_normalized_by_the_resident() {
    let request = HookPayloadFactsRequestV1 {
        schema: "guard-hook-payload-facts-request.v1".to_owned(),
        request_id: "facts-1".to_owned(),
        payload: json!({"event": "before-shell-execution"}),
    };
    let output: Value = serde_json::from_slice(&evaluate(&request).expect("facts")).expect("json");
    assert_eq!(output["result"]["event_name"], "PreToolUse");
}

#[test]
fn cli_availability_projects_worker_routes_only_for_the_matching_event_and_harness() {
    for (payload, worker_event, route) in [
        (
            json!({"event": "copilotPermissionRequest", "worker_route_request": {"harness": "copilot"}}),
            "copilotPermissionRequest",
            "permission_passthrough",
        ),
        (
            json!({"event": "copilotPermissionRequest", "worker_route_request": {"harness": "codex"}}),
            "copilotPermissionRequest",
            "hook_review",
        ),
        (
            json!({
                "event": "PreToolUse",
                "worker_route_request": {
                    "harness": "Claude_Code",
                    "event_name": "PostToolUse",
                    "tool_name": "AskUserQuestion"
                }
            }),
            "PreToolUse",
            "claude_question",
        ),
    ] {
        let output = cli_availability(payload.to_string().as_bytes()).unwrap();
        assert_eq!(output["worker_event_name"], worker_event);
        assert_eq!(output["worker_route"], route);
        if route == "permission_passthrough" {
            assert_eq!(
                output["worker_response"],
                json!({"hookSpecificOutput":{"hookEventName":worker_event}})
            );
        } else {
            assert!(output.get("worker_response").is_none());
        }
    }
    let ordinary = cli_availability(br#"{"event":"PreToolUse"}"#).unwrap();
    assert!(ordinary.get("worker_route").is_none());
    assert!(ordinary.get("worker_response").is_none());
}

#[test]
fn permission_replies_follow_the_explicit_event_and_never_settle_a_notice() {
    for host in [
        "codex",
        " Copilot ",
        "devin",
        "zcode",
        "muse",
        "claude-code",
    ] {
        let request = json!({
            "event": "Stop",
            "worker_route_request": {"event_name": "PermissionRequest", "harness": host}
        });
        let answer = cli_availability(request.to_string().as_bytes()).unwrap();
        if host == "claude-code" {
            assert!(answer.get("worker_response").is_none());
        } else {
            assert_eq!(
                answer["worker_response"],
                json!({"hookSpecificOutput": {"hookEventName": "PermissionRequest"}})
            );
        }
    }
}

#[test]
fn cli_availability_projects_the_last_nonempty_runtime_harness_value() {
    for (query, harness) in [
        (
            "%72untime-harness=Claude_Code&runtime-harness=",
            json!("Claude_Code"),
        ),
        ("runtime-harness=codex&runtime-harness=+%09", Value::Null),
        ("runtime-harness=%20claude-code%20", json!("claude-code")),
        ("unrelated=codex", Value::Null),
    ] {
        let input = json!({"runtime_harness_query": query});
        let output = cli_availability(input.to_string().as_bytes()).unwrap();
        assert_eq!(output.get("runtime_harness"), Some(&harness));
    }
}

#[test]
fn cli_availability_projects_the_final_decoded_runtime_harness_value() {
    for (values, harness) in [
        (json!(["codex", "\u{001c}Cursor\t"]), json!("Cursor")),
        (json!(["codex", ""]), Value::Null),
        (json!(["codex", false]), Value::Null),
        (json!([]), Value::Null),
    ] {
        let input = json!({"runtime_harness_values": values});
        let output = cli_availability(input.to_string().as_bytes()).unwrap();
        assert_eq!(output.get("runtime_harness"), Some(&harness));
    }
}

#[test]
fn cli_admission_uses_a_bounded_seconds_or_milliseconds_hint() {
    for (payload, budget) in [
        (json!({}), 9.75),
        (json!({"guard_remaining_seconds": 99.0}), 9.75),
        (json!({"guard_remaining_seconds": 0.2}), 0.1),
        (
            json!({"guard_remaining_seconds": 2, "guard_remaining_ms": 100}),
            1.75,
        ),
        (
            json!({"guard_remaining_seconds": -5, "guard_remaining_ms": 2000}),
            1.75,
        ),
        (
            json!({"guard_remaining_seconds": true, "guard_remaining_ms": 2000}),
            1.75,
        ),
        (
            json!({"guard_remaining_seconds": null, "guard_remaining_ms": 2000}),
            1.75,
        ),
    ] {
        let output = cli_admission(payload.to_string().as_bytes()).unwrap();
        assert_eq!(output["budget_seconds"], budget);
        assert_eq!(output["event_name"], "PreToolUse");
    }
}

#[test]
fn cli_admission_limits_transport_separately_from_review() {
    let root = std::env::current_dir().unwrap();
    for (seconds, expected) in [(0.0, 0.0), (-1.0, 0.05), (3.0, 3.0), (12.0, 10.0)] {
        let request = json!({
            "guard_remaining_seconds": seconds,
            "guard_remaining_ms": 50,
            "cwd": root,
        });
        let reply = cli_admission(request.to_string().as_bytes()).unwrap();
        assert_eq!(reply["transport_seconds"], expected);
        assert_eq!(reply["use_payload_cwd"], true);
        assert!(reply.get("cwd").is_none());
    }
}

#[test]
fn cli_admission_projects_lookup_fields_without_stamping_a_partial_environment_identity() {
    let payload = json!({
        "hook_event_name": "PostToolUse",
        "guard_remaining_ms": 1000,
        "execution_environment_inputs": {
            "PATH": "/example/bin",
            "HOME": "/example",
            "USERPROFILE": "/example",
            "XDG_CONFIG_HOME": "",
            "GIT_PAGER": "",
            "PAGER": "less -R",
            "GIT_CONFIG_NOSYSTEM": "YES",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.quotePath",
            "GIT_CONFIG_VALUE_0": "",
            "CARGO_HOME": "/example/.cargo",
            "NODE_OPTIONS": "--max-old-space-size=256",
            "LD_LIBRARY_PATH": "/example/lib"
        }
    });
    let output = cli_admission(payload.to_string().as_bytes()).unwrap();
    assert_eq!(output["event_name"], "PostToolUse");
    assert_eq!(output["budget_seconds"], 0.75);
    assert_eq!(
        output["execution_environment"],
        json!({
            "path": "/example/bin",
            "home": "/example",
            "xdg_config_home": null,
            "git_pager_disabled": true,
            "pager_disabled": true,
            "git_config_no_system": true,
            "git_config_environment_inert": true,
            "cargo_home_default": true,
            "node_options_inert": true,
            "library_search_paths": {"LD_LIBRARY_PATH": "/example/lib"}
        })
    );
}

#[test]
fn cli_availability_owns_event_posture_without_a_resident() {
    for (event, pauses, permission_request) in [
        ("UserPromptSubmit", true, false),
        ("user_prompt_submitted", true, false),
        ("PreToolUse", true, false),
        ("beforeShellExecution", true, false),
        ("permissionRequestV2", true, true),
        ("PermissionRequestV2", true, true),
        ("PermissionResponse", true, false),
        ("PermissionDenied", false, false),
        ("PermissionRequestFoo", true, false),
        ("copilotPermissionRequest", true, true),
        ("PostToolUse", false, false),
        ("post_tool", false, false),
        ("afterShellExecution", false, false),
        ("SessionStart", false, false),
        ("Stop", false, false),
    ] {
        let input = serde_json::json!({"hook_event_name": event}).to_string();
        let output = cli_availability(input.as_bytes()).unwrap();
        assert_eq!(output["pauses"], pauses, "{event}");
        assert_eq!(output["permission_request"], permission_request, "{event}");
        assert_eq!(is_permission_request(event), permission_request, "{event}");
    }

    let output = cli_availability(br#"{"hook_event_name":"copilotPermissionRequest"}"#).unwrap();
    assert_eq!(output["event_name"], "PermissionRequest");
    assert_eq!(output["worker_event_name"], "copilotPermissionRequest");
}

#[test]
fn copilot_permission_alias_preserves_the_raw_event_name() {
    let request = HookPayloadFactsRequestV1 {
        schema: "guard-hook-payload-facts-request.v1".to_owned(),
        request_id: "facts-copilot-permission".to_owned(),
        payload: json!({"event": "copilotPermissionRequest"}),
    };
    let output: Value = serde_json::from_slice(&evaluate(&request).expect("facts")).expect("json");
    assert_eq!(output["result"]["event_name"], "copilotPermissionRequest");
}

#[test]
fn python_control_strip_is_preserved() {
    let request = HookPayloadFactsRequestV1 {
        schema: "guard-hook-payload-facts-request.v1".to_owned(),
        request_id: "facts-2".to_owned(),
        payload: json!({"event": "\u{1c}PreToolUse\u{1c}"}),
    };
    let output: Value = serde_json::from_slice(&evaluate(&request).expect("facts")).expect("json");
    assert_eq!(output["result"]["event_name"], "PreToolUse");
}

#[test]
fn command_and_launch_facts_are_resident_owned() {
    let request = HookPayloadFactsRequestV1 {
        schema: "guard-hook-payload-facts-request.v1".to_owned(),
        request_id: "facts-3".to_owned(),
        payload: json!({
            "toolName": "Bash",
            "toolInput": {"command": "  echo hi  "},
            "_guard_hook_harness": "claude-code"
        }),
    };
    let output: Value = serde_json::from_slice(&evaluate(&request).expect("facts")).expect("json");
    assert_eq!(output["result"]["command"], "  echo hi  ");
    assert_eq!(output["result"]["tool_name"], "Bash");
    assert_eq!(output["result"]["launch_target"], "  echo hi  ");
    assert_eq!(
        output["result"]["artifact_id"],
        "claude-code:native-pretool:Bash"
    );
}

#[test]
fn oversized_tool_input_is_rejected_before_response_encoding() {
    let request = HookPayloadFactsRequestV1 {
        schema: "guard-hook-payload-facts-request.v1".to_owned(),
        request_id: "facts-large".to_owned(),
        payload: json!({"toolInput": {"command": "x".repeat(guard_contracts::MAX_NATIVE_RESPONSE_BYTES)}}),
    };
    assert_eq!(
        evaluate(&request).unwrap_err(),
        "hook_payload_facts_response_too_large"
    );
}
