use std::path::Path;

use super::super::super::{NativeReads, HANDSHAKE_SCHEMA};
use super::*;
use crate::guard_store_cmd_vectors_tests::temp_home;

fn config(home: &Path) -> ReadConfig {
    let handshake = json!({
        "schema": HANDSHAKE_SCHEMA,
        "auth_token": "presence-test-value",
        "guard_home": home.to_str().unwrap(),
        "store_path": home.join("guard.db").to_str().unwrap(),
        "source": "default",
        "busy_timeout_ms": 2000,
    });
    ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap()
}

#[test]
fn only_the_three_device_writes_are_routed() {
    for path in [ENROLL, ENROLL_CHALLENGE, REVOKE] {
        assert!(writes(path), "{path}");
    }
    for other in [
        "/v1/presence/devices",
        "/v1/presence/devices/enroll/extra",
        "/v1/presence",
    ] {
        assert!(!writes(other), "{other}");
    }
}

#[test]
fn a_malformed_device_request_is_refused_before_the_gate_or_the_store() {
    let home = temp_home("edge-presence-invalid");
    let config = config(&home);
    let reads = NativeReads::new(None);
    let long = "k".repeat(KEY_BYTES + 1);
    for (path, body) in [
        (ENROLL, json!({})),
        (ENROLL, json!({"public_key": "k"})),
        (ENROLL, json!({"public_key": long, "label": "Desktop"})),
        (ENROLL, json!({"public_key": "k", "label": ""})),
        (ENROLL_CHALLENGE, json!({"public_key": 7})),
        (REVOKE, json!({"device_id": ""})),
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
