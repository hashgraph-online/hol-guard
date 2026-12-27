//! A foreign resident's exact refusal must defer without running a local write.

use super::*;
use serde_json::json;
use std::time::Duration;

fn request() -> (Vec<u8>, Value) {
    // Deliberately no accessible database. The compatibility response must
    // not inspect or write a store at all, even when it knows the new op.
    let request = json!({
        "schema": GUARD_STORE_REQUEST_SCHEMA,
        "request_id": "fix-verify",
        "store_path": "/not-a-fixture-store/guard.db",
        "guard_home": "/not-a-fixture-store",
        "method": "verify_workspace_fix_proposals",
        "source": "default",
        "busy_timeout_ms": 100,
        "args": {"codebase_key":"c","worktree_key":"w","now_ms":40},
    });
    let parsed: GuardStoreRequestV1 = serde_json::from_value(request.clone()).unwrap();
    let digest = crate::guard_store_op::request_digest(&parsed).unwrap();
    let payload = serde_json::to_vec(&json!({
        "operation": "guard_store", "request": request, "deadline_budget_ms": 100,
    }))
    .unwrap();
    let response = json!({
        "schema": STORE_RESULT_SCHEMA, "request_id": parsed.request_id,
        "request_sha256": digest, "status": "error", "code": INVALID_CODE,
        "payload": {"message": METHOD_UNKNOWN},
    });
    (payload, response)
}

fn reply_value(payload: &[u8], response: &Value, deadline: Instant) -> Value {
    let bytes = serde_json::to_vec(response).unwrap();
    serde_json::from_slice(&reply(payload, bytes, deadline)).unwrap()
}

#[test]
fn only_a_bound_unknown_write_refusal_allows_the_old_verifier() {
    use crate::guard_store_op_kind::{method_kind, Kind};

    assert!(method_kind("verify_workspace_fix_proposals") == Some(Kind::Write));
    assert!(!answerable_in_isolation("verify_workspace_fix_proposals"));
    let (payload, response) = request();
    let soon = || Instant::now() + Duration::from_millis(500);
    let answer = reply_value(&payload, &response, soon());
    assert_eq!(answer["status"], "ok");
    assert_eq!(answer["code"], "ok");
    assert_eq!(answer["payload"], "workspace_fix_verification_unsupported");
    assert_eq!(answer["request_id"], response["request_id"]);
    assert_eq!(answer["request_sha256"], response["request_sha256"]);
    assert_eq!(answer["outbox_generation"], Value::Null);

    let mut current_refusal = response.clone();
    current_refusal["status"] = json!("ok");
    current_refusal["code"] = json!("ok");
    current_refusal["payload"] = json!(false);
    assert_eq!(
        reply_value(&payload, &current_refusal, soon()),
        current_refusal
    );

    let mut explicit_null = response.clone();
    explicit_null["outbox_generation"] = Value::Null;
    assert_eq!(reply_value(&payload, &explicit_null, soon()), answer);
    for (field, value) in [
        ("request_id", json!("other")),
        ("request_sha256", json!("sha256:wrong")),
        ("schema", json!("other")),
        ("status", json!("ok")),
        ("code", json!("native_guard_store_busy")),
        ("payload", json!({"message":METHOD_UNKNOWN,"extra":true})),
        ("outbox_generation", json!(0)),
        ("extra", json!("not part of the contract")),
    ] {
        let mut malformed = response.clone();
        malformed[field] = value;
        assert_eq!(
            reply_value(&payload, &malformed, soon()),
            malformed,
            "{field}"
        );
    }
    assert_eq!(reply_value(&payload, &response, Instant::now()), response);
    for (field, value) in [
        ("method", json!("set_workspace_fix_proposal_state")),
        ("schema", json!("incorrect")),
        ("args", json!({"codebase_key":"c","worktree_key":"w"})),
        (
            "args",
            json!({"codebase_key":"c","worktree_key":"w","now_ms":40,"unexpected":true}),
        ),
    ] {
        let mut modified = crate::strict_json_value(&payload).unwrap();
        modified["request"][field] = value;
        let parsed: GuardStoreRequestV1 =
            serde_json::from_value(modified["request"].clone()).unwrap();
        let mut bound = response.clone();
        bound["request_sha256"] = json!(crate::guard_store_op::request_digest(&parsed).unwrap());
        let modified = serde_json::to_vec(&modified).unwrap();
        assert_eq!(reply_value(&modified, &bound, soon()), bound, "{field}");
    }

    // Duplicate response keys cannot become an authenticated refusal by
    // last-key-wins decoding.
    let mut duplicate = serde_json::to_vec(&response).unwrap();
    duplicate.pop();
    duplicate.extend_from_slice(br#", "status": "error"}"#);
    assert_eq!(reply(&payload, duplicate.clone(), soon()), duplicate);
}

#[test]
fn pending_read_only_defers_on_a_bound_foreign_method_refusal() {
    use crate::guard_store_op_kind::{method_kind, Kind};

    assert!(method_kind("workspace_fix_verification_pending") == Some(Kind::Snapshot));
    let (payload, mut response) = request();
    let mut modified = crate::strict_json_value(&payload).unwrap();
    modified["request"]["method"] = json!("workspace_fix_verification_pending");
    modified["request"]["args"] = json!({"codebase_key":"c","worktree_key":"w"});
    let parsed: GuardStoreRequestV1 = serde_json::from_value(modified["request"].clone()).unwrap();
    response["request_sha256"] = json!(crate::guard_store_op::request_digest(&parsed).unwrap());
    let payload = serde_json::to_vec(&modified).unwrap();
    let soon = || Instant::now() + Duration::from_millis(500);
    let answer = reply_value(&payload, &response, soon());
    assert_eq!(answer["payload"], "workspace_fix_verification_unsupported");
    assert_eq!(answer["request_id"], response["request_id"]);
    assert_eq!(answer["request_sha256"], response["request_sha256"]);
    assert_eq!(answer["outbox_generation"], Value::Null);
    for (field, value) in [
        ("request_id", json!("other")),
        ("request_sha256", json!("sha256:wrong")),
        ("schema", json!("other")),
        ("code", json!("native_guard_store_busy")),
        ("payload", json!({"message":METHOD_UNKNOWN,"extra":true})),
        ("outbox_generation", json!(0)),
    ] {
        let mut malformed = response.clone();
        malformed[field] = value;
        assert_eq!(reply_value(&payload, &malformed, soon()), malformed);
    }
    assert_eq!(reply_value(&payload, &response, Instant::now()), response);
}
