use super::*;
use serde_json::json;
use std::time::Duration;

#[test]
fn only_exact_bound_foreign_finish_refusal_can_be_answered_locally() {
    let request = RunnerAuthorityRequestV1 {
        schema: guard_contracts::RUNNER_AUTHORITY_REQUEST_SCHEMA.to_owned(),
        request_id: "synthetic-finish".to_owned(),
        guard_home: "/synthetic".to_owned(),
        kind: crate::guard_store_fleet_prepared_v3::FINISH.to_owned(),
        args: json!({"prepared":{}}),
    };
    let frame =
        serde_json::to_vec(&json!({"operation":"runner_authority","request":&request})).unwrap();
    let refusal = json!({"schema":RUNNER_AUTHORITY_RESULT_SCHEMA,"status":"error",
        "code":crate::runner_authority_op::ERR_KIND,"request_id":request.request_id,
        "request_sha256":crate::runner_authority_op::request_digest(&request).unwrap()});
    let soon = || Instant::now() + Duration::from_secs(5);
    let evaluate = |reply_value: &Value, deadline| {
        let wire = serde_json::to_vec(reply_value).unwrap();
        serde_json::from_slice::<Value>(&reply(&frame, wire, deadline)).unwrap()
    };
    // Local exact finish evaluator rejects malformed carrier. A valid
    // preparation is exercised with actual prior resident in installed CI.
    let local = evaluate(&refusal, soon());
    assert_eq!(local["code"], crate::runner_authority_op::ERR_INVALID);
    assert_eq!(local["request_id"], refusal["request_id"]);
    assert_eq!(local["request_sha256"], refusal["request_sha256"]);
    for (key, value) in [
        ("request_id", json!("other")),
        ("request_sha256", json!("unbound")),
        ("code", json!(crate::runner_authority_op::ERR_INVALID)),
        ("status", json!("ok")),
    ] {
        let mut altered = refusal.clone();
        altered[key] = value;
        assert_eq!(evaluate(&altered, soon()), altered);
    }
    assert_eq!(evaluate(&refusal, Instant::now()), refusal);
}

#[test]
fn unbound_foreign_prepare_rejection_is_not_a_local_store_read() {
    let request = GuardStoreRequestV1 {
        schema: guard_contracts::GUARD_STORE_REQUEST_SCHEMA.to_owned(),
        request_id: "synthetic-prepare".to_owned(),
        store_path: "/synthetic/guard.db".to_owned(),
        guard_home: "/synthetic".to_owned(),
        method: crate::guard_store_fleet_prepared_v3::PREPARE.to_owned(),
        source: "default".to_owned(),
        busy_timeout_ms: 5000,
        args: serde_json::Map::new(),
    };
    let frame = serde_json::to_vec(&json!({"operation":"guard_store","request":request})).unwrap();
    let old = json!({"schema":STORE_RESULT_SCHEMA,"status":"error","code":INVALID_CODE,
        "request_id":"other","request_sha256":"unbound","payload":{"message":METHOD_UNKNOWN}});
    let old = serde_json::to_vec(&old).unwrap();
    assert_eq!(
        reply(&frame, old.clone(), Instant::now() + Duration::from_secs(5)),
        old
    );
}
