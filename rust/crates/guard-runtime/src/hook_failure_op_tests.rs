use serde_json::{json, Value};

use super::dispatch;

#[test]
fn frozen_delivery_matches_the_native_bridge_and_stderr_paths() {
    let projection = super::offline_delivery();
    assert_eq!(super::contract()["cli_failure_delivery"], projection);
    for (event, kind) in super::contract()["events"].as_object().unwrap() {
        assert_eq!(
            projection["stderr"][kind.as_str().unwrap()],
            json!(super::stderr_failure(event, super::RUNTIME_MISSING)),
        );
    }
}

#[test]
fn prior_bridge_requests_match_current_delivery() {
    let projection = super::offline_delivery();
    for (harness, mode) in super::contract()["cli_bridge_outage"].as_object().unwrap() {
        for event in [
            "PreToolUse",
            "UserPromptSubmit",
            "PermissionRequest",
            "Stop",
            "PostToolUse",
        ] {
            let mut args = projection["requests"][mode.as_str().unwrap()].clone();
            args["event_name"] = json!(event);
            args["harness"] = json!(harness);
            let answer = dispatch(&args).unwrap();
            let current = super::cli_delivery_failure(harness, event, false, true);
            assert_eq!(answer["document"], current["stdout"]);
            assert_eq!(
                answer.get("stderr").unwrap_or(&json!("")),
                &current["stderr"]
            );
            assert_eq!(answer["exit_code"], current["exit_code"]);
        }
    }
}

#[test]
fn offline_documents_preserve_empty_and_nonempty_delivery() {
    let rows = &super::offline_delivery()["documents"];
    for (event, row) in [
        ("post_toolcall", &rows["events"]["posttoolcall"]),
        ("Stop", &rows["events"]["stop"]),
        ("after-write-file", &rows["prefixes"]["after"]),
        ("beforeShellExecution", &rows["default"]),
        ("unknown", &rows["default"]),
    ] {
        for (index, empty) in [true, false].into_iter().enumerate() {
            let (out, _, status) = super::cli_document_failure("opencode", event, empty, false);
            let expected = if out.is_empty() {
                "silent"
            } else if status == 0 {
                "observe"
            } else {
                "pause"
            };
            assert_eq!(row[index], expected, "{event}/{empty}");
        }
    }
}

#[test]
fn offline_document_status_matches_native_delivery() {
    let rows = &super::contract()["cli_failure_delivery"]["documents"]["statuses"]["pause"];
    for harness in [
        "claude-code",
        "cursor",
        "codex",
        "pi",
        "omp",
        "opencode",
        "superagent",
        "unknown",
    ] {
        assert!(super::cli_bridge_outage(harness).is_none());
        let row = rows.get(harness).unwrap_or(&rows["*"]);
        for event in [
            "PreToolUse",
            "UserPromptSubmit",
            "PermissionRequest",
            "pre_tool_use",
            "unknown",
        ] {
            let status = crate::hook_decision_directive::document_status(
                harness,
                guard_contracts::GuardAction::Block,
                event,
            );
            assert_eq!(
                row.get(event).unwrap_or(&row["*"]),
                &json!(status),
                "{harness}/{event}"
            );
        }
    }
}

const REASON: &str = "Guard could not finish.";

#[test]
fn document_selects_prompt_guidance_only_for_prompt_events() {
    let mut args = json!({
        "harness": "copilot",
        "event_name": "userPromptSubmitted",
        "reason": REASON,
        "reason_code": "native_hook_render_unavailable",
        "prompt_reason": "Wait for the prompt review.",
    });
    let reply = dispatch(&args).unwrap();
    let prompt = reply["document"].as_str().unwrap();
    assert!(prompt.contains("Wait for the prompt review."));
    assert!(!prompt.contains(REASON));
    args["event_name"] = json!("PreToolUse");
    args["harness"] = json!("codex");
    let reply = dispatch(&args).unwrap();
    let tool = reply["document"].as_str().unwrap();
    assert!(tool.contains(REASON));
    assert!(!tool.contains("Wait for the prompt review."));
    args["prompt_reason"] = Value::Null;
    assert!(dispatch(&args).is_err());
}

fn answer(harness: &str, event_name: &str) -> (Value, i64) {
    let result = dispatch(&json!({
        "harness": harness,
        "event_name": event_name,
        "reason": REASON,
    }))
    .expect("a well-formed request");
    let document = result["document"].as_str().expect("document");
    assert!(!document.ends_with('\n'));
    (
        serde_json::from_str(document).expect("a JSON document"),
        result["exit_code"].as_i64().expect("exit code"),
    )
}

#[test]
fn grok_observe_events_answer_with_an_empty_document() {
    for event in [
        "SessionStart",
        "post_tool_use",
        "Permission-Denied",
        " SubagentStop ",
    ] {
        let result = dispatch(&json!({"harness": "grok", "event_name": event, "reason": REASON}))
            .expect("a well-formed request");
        assert_eq!(result["document"], "{}");
        assert_eq!(result["exit_code"], 0);
    }
}

#[test]
fn grok_denies_in_the_decision_envelope() {
    let (payload, code) = answer("grok", "PreToolUse");
    assert_eq!(payload, json!({"decision": "deny", "reason": REASON}));
    assert_eq!(code, 0);
}

#[test]
fn hermes_blocks_with_exit_two() {
    let (payload, code) = answer("hermes", "PreToolUse");
    assert_eq!(payload, json!({"decision": "block", "reason": REASON}));
    assert_eq!(code, 2);
}

#[test]
fn copilot_denies_a_tool_and_a_permission_request() {
    let (tool, code) = answer("copilot", "PreToolUse");
    assert_eq!(
        tool,
        json!({"permissionDecision": "deny", "permissionDecisionReason": REASON})
    );
    assert_eq!(code, 0);
    let (permission, code) = answer("copilot", "PermissionRequest");
    assert_eq!(
        permission,
        json!({"behavior": "deny", "message": REASON, "interrupt": false})
    );
    assert_eq!(code, 0);
}

#[test]
fn a_prompt_gets_the_prompt_envelope_and_exit_zero() {
    let (payload, code) = answer("kimi", "UserPromptSubmit");
    assert_eq!(payload["decision"], "block");
    assert_eq!(payload["reason_code"], "native_prompt_unavailable");
    assert_eq!(code, 0);
}

#[test]
fn an_observation_event_never_authorizes_anything() {
    let (payload, code) = answer("kimi", "PostToolUse");
    assert_eq!(payload["continue"], true);
    assert_eq!(
        payload["hookSpecificOutput"]["hookEventName"],
        "PostToolUse"
    );
    assert_eq!(code, 0);
    let (copilot, _) = answer("copilot", "PostToolUse");
    assert_eq!(copilot, json!({"permissionDecision": "allow"}));
}

#[test]
fn muse_denies_in_the_envelope_and_others_exit_two() {
    let (muse, code) = answer("muse", "PreToolUse");
    assert_eq!(muse["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(code, 0);
    let (_, code) = answer("zcode", "PreToolUse");
    assert_eq!(code, 2);
}

#[test]
fn a_permission_request_v2_denies_and_other_harnesses_use_the_generic_envelope() {
    let (payload, code) = answer("copilot", "PermissionRequestV2");
    assert_eq!(payload["behavior"], "deny");
    assert_eq!(payload["interrupt"], false);
    assert!(payload.get("permissionDecision").is_none());
    assert_eq!(code, 0);
    let (cursor, code) = answer("cursor", "PreToolUse");
    assert_eq!(cursor["hookSpecificOutput"]["permissionDecision"], "deny");
    assert_eq!(code, 2);
}

#[test]
fn the_document_is_ascii_only() {
    let result = dispatch(&json!({
        "harness": "kimi",
        "event_name": "PreToolUse",
        "reason": "caf\u{e9} \u{1f512}",
    }))
    .expect("a well-formed request");
    let document = result["document"].as_str().expect("document");
    assert!(document.is_ascii());
    assert!(document.contains("\\u00e9"));
}

#[test]
fn a_reason_code_request_uses_the_shared_fail_closed_contract() {
    let result = dispatch(&json!({
        "harness": "PI",
        "event_name": "PreToolUse",
        "reason": REASON,
        "reason_code": "native_hook_worker_unavailable"
    }))
    .expect("a well-formed request");
    let document: Value = serde_json::from_str(result["document"].as_str().unwrap()).unwrap();
    assert_eq!(document["decision"], "deny");
    assert_eq!(document["policy_action"], "block");
    assert_eq!(document["reason_code"], "native_hook_worker_unavailable");
}

#[test]
fn a_malformed_request_is_refused() {
    assert!(dispatch(&json!({"harness": "kimi", "event_name": "Stop"})).is_err());
    assert!(dispatch(&json!({"harness": 1, "event_name": "Stop", "reason": "x"})).is_err());
    assert!(dispatch(&json!(["kimi"])).is_err());
}

#[test]
fn no_bounded_harness_can_turn_an_outage_into_an_allow() {
    for harness in [
        "copilot", "grok", "hermes", "openclaw", "kimi", "zcode", "devin", "pi", "omp",
    ] {
        let (payload, _) = answer(harness, "PreToolUse");
        let decisions = [
            payload.get("decision"),
            payload.get("permissionDecision"),
            payload
                .get("hookSpecificOutput")
                .and_then(|nested| nested.get("permissionDecision")),
        ];
        assert!(!decisions.contains(&Some(&json!("allow"))), "{harness}");
        assert!(
            decisions
                .iter()
                .any(|value| matches!(value, Some(Value::String(text)) if text == "deny" || text == "block")),
            "{harness}"
        );
    }
}

#[test]
fn a_stderr_harness_refuses_only_where_something_would_run() {
    let ask = |event: &str| {
        dispatch(&json!({"harness": "muse", "event_name": event, "reason": REASON, "stderr": true}))
            .expect("a well-formed request")
    };
    for event in ["PreToolUse", "PermissionRequest", "user_prompt-submit"] {
        assert_eq!(
            ask(event),
            json!({"document": "", "stderr": REASON, "exit_code": 2}),
            "{event}"
        );
    }
    for event in [
        "PreToolCall",
        "PermissionRequestV2",
        "UserPromptSubmitted",
        " beforeShellExecution ",
    ] {
        assert_eq!(
            ask(event),
            json!({"document": "", "stderr": REASON, "exit_code": 2}),
            "{event}"
        );
    }
    for event in ["PostToolUse", "SessionStart", "Stop"] {
        assert_eq!(
            ask(event),
            json!({"document": "", "stderr": "", "exit_code": 0}),
            "{event}"
        );
    }
    assert!(dispatch(
        &json!({"harness": "muse", "event_name": "Stop", "reason": REASON, "stderr": "yes"})
    )
    .is_err());
    assert!(dispatch(
        &json!({"harness": "muse", "event_name": "Stop", "reason": REASON, "other": true})
    )
    .is_err());
}
