use super::*;
use std::time::Duration;

fn evaluate(input: Value) -> Value {
    query(&input, Instant::now() + Duration::from_secs(5))["ok"].clone()
}

#[test]
fn receipt_time_is_normalized_to_utc_with_whole_seconds() {
    for stamped in [
        "2026-10-14T12:34:00.999Z",
        "2026-10-14T14:34:00.120+02:00",
        "2026-10-14 12:34:00",
    ] {
        assert_eq!(
            canonical_receipt_time(&json!(stamped)).as_deref(),
            Some("2026-10-14T12:34:00Z")
        );
    }
    assert_eq!(canonical_receipt_time(&json!("unavailable")), None);
}

#[test]
fn an_unavailable_policy_is_not_replayed() {
    let disclaimer = evaluate(json!({
        "summary": false, "receipt_id": "receipt-fixture",
        "receipt": {"harness":"codex", "artifact_id":"pkg:npm/fixture", "policy_decision":"warn"},
        "document": null
    }));
    assert_eq!(disclaimer["note"], NOT_EVALUABLE);
    assert_eq!(disclaimer["receipt"]["recordedDecision"], "warn");
    assert!(disclaimer.get("decision").is_none());
}

#[test]
fn business_policy_is_not_replayed_as_local_rows() {
    let disclaimer = evaluate(json!({
        "summary": true, "receipt": {},
        "document": {"rules":[{"match":{"extensions":[["business","{}"]]}}]}
    }));
    assert_eq!(disclaimer["note"], BUSINESS_RULES);
    assert!(disclaimer["rule_id"].is_null());
    assert!(disclaimer.get("policy_digest").is_none());
}
