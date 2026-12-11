use super::{evaluate, render_response, Request};
use guard_command::hook_responses::Object;
use serde_json::Value;

fn base_request() -> Request {
    Request {
        schema: "guard-hook-review-pause-request.v1".into(),
        request_id: "pause-1".into(),
        custom_blocked: false,
        policy_binding_valid: true,
        exact_command_blocked: false,
        saved_decision: false,
        custom_response: false,
        reuse: None,
        containment_receipt_only: false,
        package_response: false,
        retry_peek: false,
        include_reuse_fallback: false,
    }
}

fn action(request: Request) -> String {
    let value: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    value["result"]["action"].as_str().unwrap().to_owned()
}

#[test]
fn blocks_and_binding_failures_precede_every_later_disposition() {
    let mut req = base_request();
    req.custom_blocked = true;
    req.policy_binding_valid = false;
    req.exact_command_blocked = true;
    req.saved_decision = true;
    req.package_response = true;
    assert_eq!(action(req), "custom_block");

    let mut req = base_request();
    req.policy_binding_valid = false;
    req.saved_decision = true;
    assert_eq!(action(req), "policy_binding");
}

#[test]
fn exact_saved_custom_reuse_containment_package_queue_order_is_stable() {
    let mut req = base_request();
    req.exact_command_blocked = true;
    req.saved_decision = true;
    req.custom_response = true;
    req.reuse = Some("allowed".into());
    req.containment_receipt_only = true;
    req.package_response = true;
    assert_eq!(action(req), "exact_command_block");

    let mut req = base_request();
    req.saved_decision = true;
    req.custom_response = true;
    req.reuse = Some("allowed".into());
    assert_eq!(action(req), "saved_decision");

    let mut req = base_request();
    req.custom_response = true;
    req.reuse = Some("blocked".into());
    assert_eq!(action(req), "custom_response");

    let mut req = base_request();
    req.reuse = Some("pending".into());
    req.package_response = true;
    assert_eq!(action(req), "reuse");

    let mut req = base_request();
    req.containment_receipt_only = true;
    req.package_response = true;
    assert_eq!(action(req), "containment");

    let mut req = base_request();
    req.package_response = true;
    assert_eq!(action(req), "package_response");
}

#[test]
fn malformed_reuse_is_rejected_fail_closed() {
    let mut req = base_request();
    req.reuse = Some("allow".into());
    assert_eq!(
        evaluate(&req).unwrap_err(),
        "hook_review_pause_payload_invalid"
    );
}

#[test]
fn reuse_plan_carries_its_other_disposition_only_when_requested() {
    let mut request = base_request();
    request.reuse = Some("pending".into());
    request.containment_receipt_only = true;
    request.package_response = true;
    let legacy: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(legacy["result"]["action"], "reuse");
    assert!(legacy["result"].get("without_reuse").is_none());

    request.include_reuse_fallback = true;
    let modern: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(modern["result"]["action"], "reuse");
    assert_eq!(modern["result"]["without_reuse"], "containment");

    request.saved_decision = true;
    let saved: Value = serde_json::from_slice(&evaluate(&request).unwrap()).unwrap();
    assert_eq!(saved["result"]["action"], "saved_decision");
    assert!(saved["result"].get("without_reuse").is_none());
}

#[test]
fn selected_pause_response_uses_the_canonical_pretool_shape() {
    let verdict: Object = serde_json::from_value(serde_json::json!({
        "decision": "allow",
        "minimum_action": "allow",
        "policy_action": "allow",
        "reason_code": "saved_exact_action_allow"
    }))
    .unwrap();
    let response = render_response("pi", &verdict, "accepted");
    assert_eq!(response["decision"], "allow");
    assert_eq!(response["approval_reuse_status"], "accepted");
}
