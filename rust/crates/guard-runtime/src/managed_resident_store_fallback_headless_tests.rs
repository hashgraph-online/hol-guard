//! The only migration fallback is an exact authenticated foreign refusal.
use super::*;
use serde_json::json;
use std::time::Duration;

fn request() -> (Value, Value) {
    let request = json!({
        "schema": GUARD_STORE_REQUEST_SCHEMA,
        "request_id": "headless-receipt",
        "store_path": "/not-a-fixture-store/guard.db",
        "guard_home": "/not-a-fixture-store",
        "method": "record_headless_receipt",
        "source": "default",
        "busy_timeout_ms": 100,
        "args": {"facts": {}, "new_device_id": "fixture", "now": "fixture", "event_queue_limit": 1},
    });
    let parsed: GuardStoreRequestV1 = serde_json::from_value(request.clone()).unwrap();
    let digest = crate::guard_store_op::request_digest(&parsed).unwrap();
    (
        json!({"operation":"guard_store","request":request,"deadline_budget_ms":100}),
        json!({
            "schema": STORE_RESULT_SCHEMA, "request_id": parsed.request_id,
            "request_sha256": digest, "status":"error", "code":INVALID_CODE,
            "payload":{"message":METHOD_UNKNOWN},
        }),
    )
}

fn ask(request: &Value, response: &Value, deadline: Instant) -> Value {
    serde_json::from_slice(&reply(
        &serde_json::to_vec(request).unwrap(),
        serde_json::to_vec(response).unwrap(),
        deadline,
    ))
    .unwrap()
}

#[test]
fn only_bound_foreign_unknown_headless_receipt_permits_legacy_write() {
    use crate::guard_store_op_kind::{method_kind, Kind};
    assert!(method_kind("record_headless_receipt") == Some(Kind::Write));
    assert!(!answerable_in_isolation("record_headless_receipt"));
    let (request, response) = request();
    let soon = || Instant::now() + Duration::from_millis(500);
    let answer = ask(&request, &response, soon());
    assert_eq!(answer["payload"], "headless_receipt_unsupported");
    assert_eq!(answer["status"], "ok");
    assert_eq!(answer["code"], "ok");
    assert_eq!(answer["request_id"], response["request_id"]);
    assert_eq!(answer["request_sha256"], response["request_sha256"]);
    assert_eq!(answer["outbox_generation"], Value::Null);
    for (key, value) in [
        ("request_id", json!("other")),
        ("request_sha256", json!("sha256:wrong")),
        ("schema", json!("other")),
        ("status", json!("ok")),
        ("code", json!("native_guard_store_busy")),
        ("payload", json!({"message": METHOD_UNKNOWN, "extra": true})),
        ("outbox_generation", json!(0)),
        ("extra", json!(true)),
    ] {
        let mut malformed = response.clone();
        malformed[key] = value;
        assert_eq!(ask(&request, &malformed, soon()), malformed, "{key}");
    }
    assert_eq!(ask(&request, &response, Instant::now()), response);
    let mut duplicate = serde_json::to_vec(&response).unwrap();
    duplicate.pop();
    duplicate.extend_from_slice(br#", "status": "error"}"#);
    assert_eq!(
        reply(
            &serde_json::to_vec(&request).unwrap(),
            duplicate.clone(),
            soon()
        ),
        duplicate
    );
    for (key, value) in [
        ("method", json!("add_receipt")),
        ("args", json!({"facts":{}})),
    ] {
        let mut changed = request.clone();
        changed["request"][key] = value;
        let parsed: GuardStoreRequestV1 =
            serde_json::from_value(changed["request"].clone()).unwrap();
        let mut rebound = response.clone();
        rebound["request_sha256"] = json!(crate::guard_store_op::request_digest(&parsed).unwrap());
        assert_eq!(ask(&changed, &rebound, soon()), rebound);
    }
}
