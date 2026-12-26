use super::*;
use serde_json::json;

#[test]
fn availability_is_resident_owned() {
    let mut req = request("availability");
    req.cli = Some(json!({"payload": {"hook_event_name": "copilotPermissionRequest"}}));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"))
        .payload
        .expect("payload")["response"]
        .clone();
    assert_eq!(response["event_name"], "PermissionRequest");
    assert_eq!(response["pauses"], true);
    assert_eq!(response["permission_request"], true);

    req.cli = Some(json!({"payload": {"hook_event_name": "PostToolUse"}}));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"))
        .payload
        .expect("payload")["response"]
        .clone();
    assert_eq!(response["pauses"], false);

    req.cli = Some(json!({"payload": {"hook_event_name": "SubagentEnd"}}));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"))
        .payload
        .expect("payload")["response"]
        .clone();
    assert_eq!(response["event_name"], "SubagentEnd");
    assert_eq!(response["pauses"], false);
}

#[test]
fn structured_outage_uses_the_native_renderer_with_an_unreadable_view() {
    let mut req = request("structured_outage");
    req.harness = "oh_my_pi".into();
    req.cli = Some(json!({"event_name": "PostToolUse", "view": {}}));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"));
    assert_eq!(response.status, "ok");
    let response = response.payload.expect("payload");
    assert_eq!(response["outcome"], "document");
    assert_eq!(
        response["response"]["structured_content_mediation"]["reason_code"],
        "structured_native_edge_unavailable"
    );
}

#[test]
fn worker_failure_keeps_the_availability_floor_and_withholds_unverified_destinations() {
    let mut req = request("cli_worker_failure");
    req.harness = "omp".into();
    for (event, decision, reason, withheld) in [
        ("PostToolUse", "allow", "native_hook_worker_exception", true),
        (
            "UserPromptSubmit",
            "block",
            "native_prompt_unavailable",
            false,
        ),
    ] {
        req.cli = Some(json!({"event_name": event, "view": {}, "reason": "private detail"}));
        let result = decode(evaluate_hook_render_request(&req).unwrap())
            .payload
            .unwrap();
        let response = &result["response"];
        assert_eq!(response["decision"], decision);
        assert_eq!(response["reason_code"], reason);
        assert_eq!(
            response["structured_content_mediation"]["action"] == "withhold",
            withheld
        );
        assert!(!response.to_string().contains("private detail"));
    }
}

#[test]
fn availability_response_uses_the_contract_envelope() {
    let mut req = request("availability_response");
    req.harness = "cursor".into();
    req.cli = Some(json!({
        "event_name": "PreToolUse",
        "reason": "Native review unavailable.",
        "reason_code": "native_pre_tool_unavailable",
    }));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"));
    assert_eq!(response.status, "ok");
    let response = response.payload.expect("payload");
    assert_eq!(response["outcome"], "document");
    assert_eq!(
        response["response"]["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    assert_eq!(
        response["response"]["reason_code"],
        "native_pre_tool_unavailable"
    );
}

#[test]
fn unavailable_event_projects_aliases_and_permission_passthrough_in_rust() {
    let mut req = request("unavailable_event");
    req.harness = "copilot".into();
    req.cli = Some(json!({
        "payload": {"hook_event_name": "copilotPermissionRequest"},
        "record_post_tool_activity": false,
    }));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"));
    let document = response.payload.expect("payload");
    assert_eq!(document["outcome"], "document");
    assert_eq!(document["response"]["event_name"], "PermissionRequest");
    assert_eq!(
        document["response"]["response"]["hookSpecificOutput"]["hookEventName"],
        "PermissionRequest"
    );
}

#[test]
#[cfg(unix)]
fn unavailable_event_can_include_the_structured_outage_for_its_canonical_event() {
    use crate::policy_store::policy_store_direct_lane::tests::{binding, fixture, push};

    let fixture = fixture("structured-outage");
    push(&fixture, Some(binding(&fixture, "/work/repo"))).unwrap();
    let mut req = request("unavailable_event");
    req.harness = "oh_my_pi".into();
    req.cli = Some(json!({
        "payload": {"hook_event_name": "post_toolcall"},
        "include_structured_outage": true,
    }));
    let unbound = decode(evaluate_hook_render_request(&req).expect("encoded"));
    assert!(unbound.payload.expect("payload")["response"]
        .get("structured_outage")
        .is_none());

    let document = decode(evaluate_with_store(&req, Some(&fixture.store)).expect("encoded"))
        .payload
        .expect("payload")["response"]
        .clone();
    assert_eq!(document["event_name"], "PostToolUse");
    assert_eq!(
        document["structured_outage"]["structured_content_mediation"]["action"],
        "withhold"
    );
    assert_eq!(
        document["structured_outage_response"]["structured_content_mediation"],
        document["structured_outage"]["structured_content_mediation"]
    );
    assert!(document["response"]
        .get("structured_content_mediation")
        .is_none());
}

#[test]
#[cfg(unix)]
fn workspace_outage_projection_preserves_the_legacy_envelope() {
    use crate::policy_store::policy_store_direct_lane::tests::fixture;

    let fixture = fixture("unbound-outage");
    let mut req = request("unavailable_event");
    req.harness = "codex".into();
    req.cli = Some(json!({
        "payload": {"hook_event_name": "PostToolUse"},
        "include_structured_outage": true,
    }));
    let legacy = decode(evaluate_with_store(&req, Some(&fixture.store)).expect("encoded"));
    let legacy = &legacy.payload.unwrap()["response"];
    assert!(legacy.get("structured_outage").is_none());

    req.cli.as_mut().unwrap()["workspace"] = json!("/work/repo");
    let modern = decode(evaluate_with_store(&req, Some(&fixture.store)).expect("encoded"));
    let modern = &modern.payload.unwrap()["response"];
    assert_eq!(modern["response"], legacy["response"]);
    assert_eq!(
        modern["post_tool_activity_pending"],
        legacy["post_tool_activity_pending"]
    );
    assert_eq!(modern["structured_outage"], json!({}));
    assert_eq!(modern["structured_outage_response"], legacy["response"]);
}

#[test]
fn standalone_unavailable_event_matches_the_resident_without_recording_evidence() {
    for (harness, wire_event, event, pending) in [
        (
            "claude-code",
            "PermissionRequestV2",
            "PermissionRequest",
            false,
        ),
        ("codex", "beforeShellExecution", "PreToolUse", false),
        ("pi", "post_toolcall", "PostToolUse", true),
        (
            "claude-code",
            "PostToolUseFailure",
            "PostToolUseFailure",
            true,
        ),
    ] {
        let payload = json!({"hook_event_name": wire_event});
        let input = json!({"harness": harness, "payload": payload});
        let standalone = unavailable_event::cli(&serde_json::to_vec(&input).unwrap()).unwrap();

        let mut req = request("unavailable_event");
        req.harness = harness.into();
        req.cli = Some(json!({"payload": payload}));
        let resident = decode(evaluate_hook_render_request(&req).expect("encoded"));
        assert_eq!(resident.status, "ok");
        assert_eq!(standalone, resident.payload.expect("payload")["response"]);
        assert_eq!(standalone["event_name"], event);
        assert_eq!(standalone["activity_recorded"], false);
        assert_eq!(standalone["post_tool_activity_pending"], pending);
    }
}

#[test]
fn standalone_structured_outage_withholds_only_the_affected_destinations() {
    for (harness, event, withholds) in [
        ("pi", "post_toolcall", true),
        ("oh-my-pi", "PostToolUse", true),
        ("pi", "PostToolUseFailure", false),
        ("codex", "PostToolUse", false),
    ] {
        let input = json!({
            "harness": harness,
            "payload": {"hook_event_name": event},
            "include_structured_outage": true,
        });
        let standalone = unavailable_event::cli(&serde_json::to_vec(&input).unwrap()).unwrap();
        let mut delivery = standalone["response"].as_object().unwrap().clone();
        if withholds {
            assert_eq!(
                standalone["structured_outage"]["structured_content_mediation"]["action"],
                "withhold"
            );
            delivery.extend(standalone["structured_outage"].as_object().unwrap().clone());
        } else {
            assert_eq!(standalone["structured_outage"], json!({}));
        }
        assert_eq!(
            standalone["structured_outage_response"],
            Value::Object(delivery)
        );
        assert_eq!(standalone["activity_recorded"], false);
    }
}

#[test]
fn standalone_unavailable_event_preserves_bounded_reason_fields() {
    let input = json!({
        "harness": "codex",
        "payload": {"hook_event_name": "PreToolUse"},
        "reason_code": "native_policy_update_pending",
        "reason": "Policy update is still being applied.",
        "prompt_reason": "Prompt policy update is still being applied.",
    });
    let standalone = unavailable_event::cli(&serde_json::to_vec(&input).unwrap()).unwrap();

    assert_eq!(
        standalone["response"]["reason_code"],
        "native_policy_update_pending"
    );
    assert_eq!(
        standalone["response"]["hookSpecificOutput"]["permissionDecisionReason"],
        "Policy update is still being applied."
    );
}

#[test]
fn unavailable_event_denies_pre_tool_and_preserves_post_tool_activity_marker() {
    let mut req = request("unavailable_event");
    req.harness = "cursor".into();
    req.cli = Some(json!({
        "payload": {"hook_event_name": "PreToolUse"},
        "record_post_tool_activity": true,
        "record_pre_tool_activity": true,
    }));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"));
    let document = response.payload.expect("payload")["response"].clone();
    assert_eq!(document["event_name"], "PreToolUse");
    assert_eq!(document["activity_recorded"], false);
    assert_eq!(
        document["response"]["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
}

#[test]
fn unavailable_event_watch_continue_is_rendered_by_rust() {
    let mut req = request("unavailable_event");
    req.harness = "pi".into();
    req.cli = Some(json!({
        "payload": {"hook_event_name": "PreToolUse"},
        "record_post_tool_activity": false,
        "watch_continue": true,
        "reason_code": "native_command_control_binding_unavailable",
    }));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"));
    let document = response.payload.expect("payload")["response"].clone();
    assert_eq!(document["event_name"], "PreToolUse");
    assert_eq!(document["watch_continue"], true);
    assert_eq!(document["response"]["decision"], "allow");
    assert_eq!(document["response"]["policy_action"], "warn");
    assert_eq!(
        document["response"]["reason_code"],
        "native_command_control_binding_unavailable"
    );

    req.cli.as_mut().unwrap()["payload"]["hook_event_name"] = json!("UserPromptSubmit");
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"));
    let document = &response.payload.expect("payload")["response"];
    assert_eq!(document["event_name"], "UserPromptSubmit");
    assert_eq!(document["watch_continue"], false);
    assert_ne!(document["response"]["decision"], "allow");
}

#[test]
fn fail_closed_verdict_uses_the_rust_contract_envelope() {
    let mut req = request("fail_closed_verdict");
    req.harness = "pi".into();
    req.cli = Some(json!({
        "verdict": {
            "decision": "allow",
            "minimum_action": "allow",
            "policy_action": "allow",
        }
    }));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"));
    assert_eq!(response.status, "ok");
    let response = response.payload.expect("payload");
    assert_eq!(response["outcome"], "document");
    assert_eq!(response["response"]["decision"], "deny");
    assert_eq!(response["response"]["policy_action"], "block");
    assert_eq!(
        response["response"]["reason_code"],
        "native_hook_render_unavailable"
    );
}

#[test]
fn fail_closed_verdict_trims_reason_fields_like_the_python_adapter() {
    let mut req = request("fail_closed_verdict");
    req.harness = "cursor".into();
    req.cli = Some(json!({
        "verdict": {
            "decision": "deny",
            "minimum_action": "block",
            "reason": "  blocked  ",
            "reason_code": " native_block ",
        }
    }));
    let response = decode(evaluate_hook_render_request(&req).expect("encoded"));
    let response = response.payload.expect("payload")["response"].clone();
    assert_eq!(
        response["hookSpecificOutput"]["permissionDecisionReason"],
        "blocked"
    );
    assert_eq!(response["reason_code"], "native_block");
}
