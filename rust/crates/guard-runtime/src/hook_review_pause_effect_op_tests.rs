use super::{evaluate, store_effect, validate_store_method, Request};
use serde_json::{json, Map, Value};

fn request(action: &str) -> Request {
    Request {
        schema: "guard-hook-review-pause-effect-request.v1".into(),
        request_id: "pause-effect-1".into(),
        action: action.into(),
        store: None,
    }
}

#[test]
fn non_stateful_pause_effects_are_shape_only() {
    let value: Value =
        serde_json::from_slice(&evaluate(&request("containment"), None).unwrap()).unwrap();
    assert_eq!(value["schema"], "guard-hook-review-pause-effect-result.v1");
    assert_eq!(value["result"]["request_id"], "pause-effect-1");
    assert_eq!(value["result"]["action"], "containment");
    assert_eq!(value["result"]["payload"], Value::Null);
}

#[test]
fn stateful_methods_are_bound_to_their_pause_effect() {
    assert!(validate_store_method("reuse", "settle_native_review_reuse").is_ok());
    assert!(validate_store_method("reuse", "settle_claimed_native_review").is_ok());
    assert!(validate_store_method("reuse", "record_native_review_admission").is_ok());
    assert!(validate_store_method("queue", "queue_native_review").is_ok());
    assert!(validate_store_method("queue", "queue_bound_bash_review").is_ok());
    assert!(validate_store_method("queue", "settle_native_review_reuse").is_err());
    assert!(validate_store_method("containment", "queue_native_review").is_err());
}

#[test]
fn guard_store_bridge_requires_a_method_and_argument_object() {
    let mut args = Map::new();
    args.insert("action".into(), json!("queue"));
    args.insert("method".into(), json!("queue_native_review"));
    args.insert("args".into(), json!({"review_input": {}}));
    let effect = store_effect(&args).unwrap();
    assert_eq!(effect.method, "queue_native_review");
    assert_eq!(effect.args["review_input"], json!({}));
    assert!(store_effect(&Map::new()).is_err());
}

#[test]
fn malformed_effect_payload_fails_closed() {
    let mut req = request("reuse");
    req.schema = "wrong".into();
    assert_eq!(
        evaluate(&req, None).unwrap_err(),
        "native_hook_review_pause_effect_payload_invalid"
    );
}

#[test]
fn stateful_actions_require_the_guard_store_request() {
    let err = evaluate(&request("queue"), None).unwrap_err();
    assert_eq!(err, "native_hook_review_pause_effect_store_invalid");
}
