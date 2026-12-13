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
fn review_queue_failure_rejects_missing_verdict() {
    let actual = decode(evaluate_hook_render_request(&request("review_queue_failed")).unwrap());
    assert_eq!(actual.code, "native_hook_render_invalid");
    assert!(actual.payload.is_none());
}
