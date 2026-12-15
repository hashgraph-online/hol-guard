use std::path::Path;

use super::super::super::{NativeReads, HANDSHAKE_SCHEMA};
use super::*;
use crate::guard_store_cmd_vectors_tests::temp_home;

fn config(home: &Path) -> ReadConfig {
    let handshake = json!({
        "schema": HANDSHAKE_SCHEMA,
        "auth_token": "effects-test-value",
        "guard_home": home.to_str().unwrap(),
        "store_path": home.join("guard.db").to_str().unwrap(),
        "source": "default",
        "busy_timeout_ms": 2000,
    });
    ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap()
}

#[test]
fn only_the_effect_answers_and_their_challenge_are_routed() {
    assert!(writes(ANSWER));
    assert!(writes(REMOVE));
    assert!(writes(CHALLENGE));
    for other in [
        "/v1/effects/reviews",
        "/v1/effects/decisions",
        "/v1/effects/reviews/decision/extra",
        "/v1/effects/reviews/challenge/extra",
    ] {
        assert!(!writes(other), "{other}");
    }
}

#[test]
fn a_malformed_answer_is_refused_before_the_gate_or_the_store() {
    let home = temp_home("edge-effects-invalid");
    let config = config(&home);
    let reads = NativeReads::new(None);
    let long = "e".repeat(ID_BYTES + 1);
    for body in [
        json!({}),
        json!({"review_id": "effect-0123"}),
        json!({"review_id": "effect-0123", "choice": "deny"}),
        json!({"review_id": "effect-0123", "choice": "allow-forever"}),
        json!({"review_id": "", "choice": "allow-once"}),
        json!({"review_id": long, "choice": "always-allow"}),
        json!({"review_id": 7, "choice": "allow-once"}),
    ] {
        let payload = body.as_object().unwrap();
        assert_eq!(
            post(ANSWER, payload, &config, &reads),
            Some(invalid()),
            "{body}"
        );
    }
    let empty = Map::new();
    assert_eq!(post(REMOVE, &empty, &config, &reads), Some(invalid()));
    for body in [
        json!({}),
        json!({"review_id": "effect-0123", "choice": "deny"}),
    ] {
        let payload = body.as_object().unwrap();
        assert_eq!(post(CHALLENGE, payload, &config, &reads), Some(invalid()));
    }
    assert!(!home.join("guard.db").exists(), "nothing reached the store");
}
