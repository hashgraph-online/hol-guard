//! Marked Blood update approval identity and fresh-only reuse tests.

use super::*;

fn mark_blood_resolution(request: &mut Value) {
    request["evaluation"]["reasons"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "code": "blood_update_resolution",
            "message": "Review the new resolution.",
            "severity": "high",
            "source": "guard-local"
        }));
}

#[test]
fn a_blood_resolution_never_reuses_retained_exact_authority() {
    let vectors: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    let fixture = vectors
        .iter()
        .find(|item| item["name"] == "durable_allow_require_reapproval")
        .unwrap();
    for scope in ["artifact", "workspace", "publisher", "harness"] {
        let mut vector = fixture.clone();
        vector["request"]["decision"]["scope"] = json!(scope);
        if scope == "publisher" {
            vector["request"]["decision"]["artifact_id"] = Value::Null;
            vector["request"]["decision"]["publisher"] = json!("guard-publisher");
        }
        mark_blood_resolution(&mut vector["request"]);
        let payload = run(&request(&vector, None)).unwrap();
        assert_eq!(payload["claim"], Value::Null);
        assert_eq!(payload["reused"], json!(false));
        assert_eq!(
            applied(&vector, &payload)["policy_action"],
            json!("require-reapproval")
        );
    }
}

#[test]
fn a_blood_resolution_keeps_fresh_consuming_approvals_and_stronger_blocks() {
    let vectors: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    let mut vector = vectors
        .iter()
        .find(|item| item["name"] == "fresh_expiring_request_require_reapproval")
        .unwrap()
        .clone();
    mark_blood_resolution(&mut vector["request"]);
    let artifact_id = vector["request"]["artifact_id"].clone();
    let artifact_hash = vector["request"]["artifact_hash"].clone();
    vector["request"]["approval_request"] = json!({
        "request_id": "req-1",
        "artifact_type": "package_request",
        "status": "resolved",
        "resolution_action": "allow",
        "resolution_scope": "artifact",
        "artifact_id": artifact_id,
        "artifact_hash": artifact_hash,
    });
    vector["request"]["decision"]["expires_at"] = json!("2099-01-01T00:00:00Z");
    for key in ["request_id", "artifact_id", "artifact_hash", "status"] {
        let mut mismatched = vector.clone();
        mismatched["request"]["approval_request"]
            .as_object_mut()
            .unwrap()
            .remove(key);
        let refusal = run(&request(&mismatched, None)).unwrap();
        assert_eq!(refusal["claim"], Value::Null, "{key}");
        assert_eq!(refusal["reused"], false, "{key}");
    }
    for malformed in [json!(""), json!(42)] {
        let mut invalid = vector.clone();
        invalid["request"]["decision"]["request_id"] = malformed;
        let refusal = run(&request(&invalid, None)).unwrap();
        assert_eq!(refusal["claim"], Value::Null);
        assert_eq!(refusal["reused"], false);
    }
    let payload = run(&request(&vector, None)).unwrap();
    assert_eq!(payload["claim"], json!("store"));
    assert_eq!(payload["claim_disposition"], json!("consumed"));
    assert_eq!(payload["reused"], json!(true));

    let failed = run(&request(&vector, Some(false))).unwrap();
    assert_eq!(failed["reused"], json!(false));
    assert_eq!(
        applied(&vector, &failed)["policy_action"],
        json!("require-reapproval")
    );

    vector["request"]["current_action"] = json!("block");
    let blocked = run(&request(&vector, None)).unwrap();
    assert_eq!(blocked["claim"], Value::Null);
    assert_eq!(applied(&vector, &blocked)["policy_action"], json!("block"));

    let (view, cloud) = waited_exact_cloud(|r| {
        mark_blood_resolution(r);
        r["decision"]["expires_at"] = json!("2099-01-01T00:00:00Z");
    });
    assert_eq!(view["policy_action"], json!("allow"));
    assert_eq!(cloud["claim"], json!("exact_cloud"));
    assert_eq!(cloud["claim_disposition"], json!("consumed"));
}

#[test]
fn a_blood_resolution_generic_batch_never_promises_special_consumption() {
    let mut hydrated = Value::Null;
    let (_, payload) = waited_exact_cloud(|r| {
        mark_blood_resolution(r);
        r["decision"]["expires_at"] = json!("2099-01-01T00:00:00Z");
        r["claim_saved_approval"] = json!(false);
        hydrated = r.clone();
    });
    assert_eq!(payload["reused"], json!(true));
    let request = request(&json!({"request": hydrated}), None);
    let generic = resolve_unclaimed_resolution(&request).unwrap();
    assert!(!generic.reused);
    assert_eq!(generic.claim_disposition, None);
    assert_eq!(generic.output["policy_action"], json!("require-reapproval"));
}

#[test]
fn a_blood_resolution_with_no_saved_authority_keeps_fresh_review() {
    let vectors: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    let mut vector = vectors
        .iter()
        .find(|item| item["name"] == "durable_allow_require_reapproval")
        .unwrap()
        .clone();
    vector["request"]
        .as_object_mut()
        .unwrap()
        .remove("decision");
    vector["request"]["evaluation"]["policy_action"] = json!("review");
    vector["request"]["current_action"] = json!("review");
    mark_blood_resolution(&mut vector["request"]);
    // A reply patches the request view, not the unmodified historical base.
    vector["base"]["policy_action"] = json!("review");
    vector["base"]["reasons"] = vector["request"]["evaluation"]["reasons"].clone();
    let payload = run(&request(&vector, None)).unwrap();
    assert!(payload["patch"].get("policy_action").is_none());
    assert_eq!(payload["claim"], Value::Null);
    assert_eq!(payload["reused"], json!(false));
    assert_eq!(applied(&vector, &payload)["policy_action"], "review");

    vector["request"]["ignored_integrity"] = json!(true);
    let rejected = run(&request(&vector, None)).unwrap();
    assert_eq!(rejected["claim"], Value::Null);
    assert_eq!(rejected["reused"], json!(false));
    assert_eq!(
        applied(&vector, &rejected)["policy_action"],
        "require-reapproval"
    );
}

#[test]
fn blood_update_requires_matching_request_ids() {
    let setup = |r: &mut Value| {
        r["evaluation"]["reasons"] = json!([{"code":"blood_update_resolution"}]);
        r["decision"]["expires_at"] = json!("2099-01-01T00:00:00Z");
    };
    assert_eq!(waited_exact_cloud(setup).1["claim"], "exact_cloud");
    for side in ["approval_request", "decision"] {
        for bad in [Value::Null, json!(" "), json!(2), json!("other")] {
            let (_, payload) = waited_exact_cloud(|r| {
                setup(r);
                if bad.is_null() {
                    r[side].as_object_mut().unwrap().remove("request_id");
                } else {
                    r[side]["request_id"] = bad;
                }
            });
            assert_eq!(payload["reused"], false);
            assert!(payload["claim"].is_null());
        }
    }
}

#[test]
fn a_marked_blood_update_refuses_expired_or_unparseable_live_grants() {
    for expiry in ["2000-01-01T00:00:00Z", "2099-01-01", ""] {
        let (_, held) = waited_exact_cloud(|r| {
            mark_blood_resolution(r);
            r["decision"]["expires_at"] = json!(expiry);
        });
        assert_eq!(held["reused"], false, "{expiry}");
        assert!(held["claim"].is_null(), "{expiry}");
    }
}

#[test]
fn marked_legacy_local_once_uses_the_real_consuming_claim_without_decision_id() {
    let vectors: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    let mut vector = vectors
        .iter()
        .find(|item| item["name"] == "legacy_local_claim_ok")
        .unwrap()
        .clone();
    let req = &mut vector["request"];
    mark_blood_resolution(req);
    req["decision"]["decision_id"] = Value::Null;
    req["decision"]["expires_at"] = json!("2099-01-01T00:00:00Z");
    req["approval_request"]["request_id"] = req["decision"]["request_id"].clone();
    let payload = run(&request(&vector, None)).unwrap();
    assert_eq!(payload["claim"], json!("legacy_local"));
    assert_eq!(payload["claim_disposition"], json!("consumed"));
    let refused = run(&request(&vector, Some(false))).unwrap();
    assert_eq!(refused["reused"], false);
    let mut mismatch = vector.clone();
    mismatch["request"]["approval_request"]["request_id"] = json!("different-request");
    let held = run(&request(&mismatch, None)).unwrap();
    assert_eq!(held["claim"], Value::Null);
    assert_eq!(held["reused"], false);
}
