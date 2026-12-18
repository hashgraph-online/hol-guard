use super::*;

#[test]
fn network_status_reports_no_protection_without_a_backend() {
    let (status, body) = status().unwrap();
    assert_eq!(status, 200);
    assert_eq!(body["schema"], "guard.network-status.v1");
    assert_eq!(body["protection_active"], false);
    assert_eq!(body["effective_grade"], "unavailable");
    assert_eq!(body["backends"].as_array().unwrap().len(), 4);
}

#[test]
fn supervisor_health_is_the_unavailable_phase() {
    let health = supervisor_health();
    assert_eq!(health["phase"], "unavailable");
    assert_eq!(health["effective_grade"], "unavailable");
    assert_eq!(health["permits_enforcement"], false);
    assert_eq!(health["independently_observed"], false);
    let (_, body) = status().unwrap();
    assert_eq!(body["supervisor"]["phase"], "unavailable");
    assert_eq!(body["supervisor"]["permits_enforcement"], false);
}

fn config(fingerprint: Option<&str>) -> ReadConfig {
    let mut handshake = json!({
        "schema": super::super::HANDSHAKE_SCHEMA,
        "auth_token": "network-test-value",
        "guard_home": "/tmp/guard-home",
        "store_path": "/tmp/guard-home/guard.db",
        "source": "default",
        "busy_timeout_ms": 2000,
    });
    if let Some(fingerprint) = fingerprint {
        handshake["daemon_fingerprint"] = json!(fingerprint);
    }
    ReadConfig::from_line(&serde_json::to_vec(&handshake).unwrap()).unwrap()
}

#[test]
fn containment_health_without_a_daemon_fingerprint_is_left_to_the_daemon() {
    assert!(containment_health(&config(None)).is_none());
    assert!(containment_health(&config(Some("not-a-digest"))).is_none());
    assert!(containment_health(&config(Some(&"A".repeat(64)))).is_none());
    assert!(containment_repair_signals(&config(None)).is_none());
}

#[test]
fn containment_repair_preserves_the_check_names_and_evidence_errors() {
    let signals = containment_evidence_signals(&json!({"backend": "macos-sandbox"})).unwrap();
    assert_eq!(signals.len(), CONTAINMENT_CHECK_IDS.len());
    for check in CONTAINMENT_CHECK_IDS {
        assert_eq!(
            signals[check],
            json!({"status": "fail", "reason_code": "containment_health_invalid"})
        );
    }
}
