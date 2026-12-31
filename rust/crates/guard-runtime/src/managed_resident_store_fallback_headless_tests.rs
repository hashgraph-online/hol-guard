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

#[test]
fn shared_bound_refusal_keeps_each_method_marker_separate() {
    let (headless, response) = request();
    let soon = || Instant::now() + Duration::from_millis(500);
    assert!(defer_unknown_fix_verification(
        &serde_json::to_vec(&headless).unwrap(),
        &response,
        soon()
    )
    .is_none());
    for (method, args) in [
        (
            "verify_workspace_fix_proposals",
            json!({"codebase_key":"c", "worktree_key":"w", "now_ms":1}),
        ),
        (
            "workspace_fix_verification_pending",
            json!({"codebase_key":"c", "worktree_key":"w"}),
        ),
    ] {
        let mut verification = headless.clone();
        verification["request"]["method"] = json!(method);
        verification["request"]["args"] = args;
        let parsed: GuardStoreRequestV1 =
            serde_json::from_value(verification["request"].clone()).unwrap();
        let mut bound = response.clone();
        bound["request_sha256"] = json!(crate::guard_store_op::request_digest(&parsed).unwrap());
        assert!(defer_unknown_headless_receipt(
            &serde_json::to_vec(&verification).unwrap(),
            &bound,
            soon()
        )
        .is_none());
        assert_eq!(
            ask(&verification, &bound, soon())["payload"],
            "workspace_fix_verification_unsupported"
        );
    }
}

#[test]
fn only_local_translation_can_emit_the_headless_no_write_marker() {
    let (request, response) = request();
    let payload = serde_json::to_vec(&request).unwrap();
    let old_refusal = serde_json::to_vec(&response).unwrap();
    assert!(!bound_store_peer_response_invalid(&payload, &old_refusal));
    let deadline = Instant::now() + Duration::from_millis(500);
    assert_eq!(
        ask(&request, &response, deadline)["payload"],
        HEADLESS_UNSUPPORTED
    );

    let mut peer = response.clone();
    peer["status"] = json!("ok");
    peer["code"] = json!("ok");
    peer["payload"] = json!(HEADLESS_UNSUPPORTED);
    let marker = serde_json::to_vec(&peer).unwrap();
    // A peer response may reach either the same-runtime or foreign path;
    // neither is a producer of the local compatibility marker.
    assert!(bound_store_peer_response_invalid(&payload, &marker));
    peer["payload"] =
        json!({"id":"receipt","operation":"scan","status":"completed","timestamp":"time"});
    assert!(!bound_store_peer_response_invalid(
        &payload,
        &serde_json::to_vec(&peer).unwrap()
    ));

    let mut duplicate = serde_json::to_vec(&peer).unwrap();
    duplicate.pop();
    duplicate.extend_from_slice(br#", "payload": "headless_receipt_unsupported"}"#);
    assert!(bound_store_peer_response_invalid(&payload, &duplicate));
    assert!(bound_store_peer_response_invalid(&payload, b"{"));
    assert!(bound_store_peer_response_invalid(&payload, b"[]"));

    let mut unrelated = request.clone();
    unrelated["request"]["method"] = json!("add_receipt");
    assert!(!bound_store_peer_response_invalid(
        &serde_json::to_vec(&unrelated).unwrap(),
        &marker
    ));
}

#[test]
fn bound_consumer_refusal_is_the_only_legacy_persistence_marker() {
    let (mut request, mut response) = request();
    request["request"]["method"] = json!("record_consumer_artifact_persistence");
    request["request"]["args"] = json!({
        "inventory": {}, "capability_json": "{}", "provenance_json": null,
        "diff": null, "snapshot_json": null,
    });
    let parsed: GuardStoreRequestV1 = serde_json::from_value(request["request"].clone()).unwrap();
    response["request_sha256"] = json!(crate::guard_store_op::request_digest(&parsed).unwrap());
    let payload = serde_json::to_vec(&request).unwrap();
    let soon = || Instant::now() + Duration::from_millis(500);
    let answer = ask(&request, &response, soon());
    assert_eq!(answer["payload"], CONSUMER_PERSISTENCE_UNSUPPORTED);
    assert!(!answerable_in_isolation(
        "record_consumer_artifact_persistence"
    ));
    assert!(bound_store_peer_response_invalid(
        &payload,
        &serde_json::to_vec(&answer).unwrap()
    ));
    assert!(!bound_store_peer_response_invalid(
        &payload,
        &serde_json::to_vec(&response).unwrap()
    ));
    for (key, value) in [
        ("request_id", json!("other")),
        ("request_sha256", json!("sha256:wrong")),
        ("payload", json!({"message": METHOD_UNKNOWN, "extra": true})),
        ("outbox_generation", json!(0)),
        ("code", json!("native_guard_store_busy")),
    ] {
        let mut malformed = response.clone();
        malformed[key] = value;
        assert_eq!(ask(&request, &malformed, soon()), malformed, "{key}");
    }
    let mut duplicate = serde_json::to_vec(&response).unwrap();
    duplicate.pop();
    duplicate.extend_from_slice(br#", "status": "error"}"#);
    assert!(bound_store_peer_response_invalid(&payload, &duplicate));
}
