use super::*;

fn request(kind: &str) -> HookRenderRequestV1 {
    serde_json::from_value(json!({
        "schema": guard_contracts::HOOK_RENDER_REQUEST_SCHEMA,
        "request_id": "queue-failure-fixture",
        "kind": kind,
        "harness": "codex",
    }))
    .unwrap()
}

fn decode(bytes: Vec<u8>) -> HookRenderResultV1 {
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn review_queue_failure_matches_the_previous_pretool_deny() {
    for harness in ["codex", "claude-code", "omp", "pi"] {
        let mut req = request("review_queue_failed");
        req.harness = harness.to_owned();
        req.cli = Some(json!({"verdict": {
            "decision": "allow", "minimum_action": "warn", "policy_action": "warn",
            "reason_code": "test_reason", "reason": "example fixture",
        }}));
        let actual = decode(evaluate_hook_render_request(&req).unwrap());

        let mut previous = request("pre_tool");
        previous.harness = req.harness.clone();
        previous.verdict = Some(json!({
            "decision": "deny", "minimum_action": "block", "policy_action": "block",
            "reason_code": "native_review_queue_failed",
            "reason": "HOL Guard could not record this review for approval.",
        }));
        let expected = decode(evaluate_hook_render_request(&previous).unwrap());
        assert_eq!(actual.status, "ok", "{harness}");
        let payload = actual.payload.unwrap();
        let response = &payload["response"];
        let standalone = json!({"kind": "review_queue_failed", "harness": harness});
        let bytes = serde_json::to_vec(&standalone).unwrap();
        assert_eq!(&unavailable_event::cli(&bytes).unwrap(), response);
        assert_eq!(
            response,
            &expected.payload.unwrap()["response"],
            "{harness}"
        );
        assert!(response.get("approval_request_id").is_none());
        assert!(response.get("approval_url").is_none());
    }
}

#[test]
fn standalone_queue_failure_accepts_no_verdict_or_approval() {
    let mut request = json!({"kind": "review_queue_failed", "harness": "codex"});
    for key in ["verdict", "approval_url", "payload", "reason"] {
        request[key] = json!("unexpected");
        assert!(unavailable_event::cli(&serde_json::to_vec(&request).unwrap()).is_err());
        request.as_object_mut().unwrap().remove(key);
    }
}

#[test]
fn review_queue_failure_rejects_missing_verdict() {
    let actual = decode(evaluate_hook_render_request(&request("review_queue_failed")).unwrap());
    assert_eq!(actual.code, "native_hook_render_invalid");
    assert!(actual.payload.is_none());
}

#[test]
fn fail_closed_review_verdict_strips_the_unsigned_approval_link() {
    let mut req = request("fail_closed_review_verdict");
    let url = "/approvals/fixture";
    req.cli = Some(json!({
        "approval_url": url,
        "verdict": {
            "decision": "deny",
            "reason_code": "native_pre_tool_review",
            "reason": format!("Needs review. Open HOL Guard to approve or keep this blocked: {url}."),
        },
    }));
    let actual = decode(evaluate_hook_render_request(&req).unwrap());
    assert_eq!(actual.status, "ok");
    let response = &actual.payload.unwrap()["response"];
    let safe_verdict = json!({
        "decision": "deny",
        "reason_code": "native_pre_tool_review",
        "reason": "Needs review. Open HOL Guard to approve or keep this blocked.",
    });
    let expected = guard_command::hook_responses::fail_closed::verdict_response(
        "codex",
        safe_verdict.as_object().unwrap(),
    )
    .unwrap();
    assert_eq!(response, &Value::Object(expected));
    assert!(!response.to_string().contains(url));
}
