use std::path::Path;

use super::super::super::super::{NativeReads, HANDSHAKE_SCHEMA};
use super::*;
use crate::guard_store_cmd_vectors_tests::temp_home;

fn config(home: &Path) -> ReadConfig {
    let handshake = json!({
        "schema": HANDSHAKE_SCHEMA,
        "auth_token": "grants-test-value",
        "guard_home": home.to_str().unwrap(),
        "store_path": home.join("guard.db").to_str().unwrap(),
        "source": "default",
        "busy_timeout_ms": 2000,
    });
    ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap()
}

#[test]
fn only_the_grant_writes_are_routed() {
    for path in [CHALLENGE, ISSUE, REVOKE] {
        assert!(writes(path), "{path}");
    }
    for other in [
        "/v1/effects/grants",
        "/v1/effects/grants/issue/extra",
        "/v1/effects/grants/consume",
    ] {
        assert!(!writes(other), "{other}");
    }
}

#[test]
fn a_malformed_grant_request_is_refused_before_the_gate_or_the_store() {
    let home = temp_home("edge-grants-invalid");
    let config = config(&home);
    let reads = NativeReads::new(None);
    let long = "g".repeat(ID_BYTES + 1);
    for (path, body) in [
        (CHALLENGE, json!({})),
        (CHALLENGE, json!({"grant": "package.publish.registry"})),
        (ISSUE, json!({"request_id": "mg-0123"})),
        (ISSUE, json!({"grant": {}, "request_id": ""})),
        (ISSUE, json!({"grant": {}, "request_id": long})),
        (REVOKE, json!({})),
        (REVOKE, json!({"grant_id": 7})),
    ] {
        let payload = body.as_object().unwrap();
        assert_eq!(
            post(path, payload, &config, &reads),
            Some(invalid()),
            "{path} {body}"
        );
    }
    assert!(!home.join("guard.db").exists(), "nothing reached the store");
}

#[test]
fn a_refusal_names_presence_apart_from_a_grant_the_store_would_not_take() {
    assert_eq!(status(&json!({ "issued": true })), 200);
    assert_eq!(status(&json!({ "error": "presence_required" })), 403);
    assert_eq!(status(&json!({ "error": "mission_grant_expiry" })), 409);
}
