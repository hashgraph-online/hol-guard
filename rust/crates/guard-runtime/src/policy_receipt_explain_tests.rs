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
        "2026-10-14T12:34",
        "2026-10-14 12:34Z",
        "2026-10-14T14:34+02",
        "2026-10-14T14:34+0200",
        "2026-10-14T14:34+02:00",
        "20261014T1434+0200",
        "2026-W42-3T12:34",
        "2026-10-14T12:34:01,900000+00:00:01.5",
    ] {
        assert_eq!(
            canonical_receipt_time(&json!(stamped)).as_deref(),
            Some("2026-10-14T12:34:00Z")
        );
    }
    assert_eq!(
        canonical_receipt_time(&json!("2026-10-15T00:15-00:00:00.5")).as_deref(),
        Some("2026-10-15T00:15:00Z")
    );
    assert_eq!(
        canonical_receipt_time(&json!("2026-10-14T00:00+00:00:00.5")).as_deref(),
        Some("2026-10-14T00:00:00Z")
    );
    assert_eq!(
        canonical_receipt_time(&json!("2026-10-14T00:00+00:00:01.5")).as_deref(),
        Some("2026-10-13T23:59:58Z")
    );
    for malformed in [
        "unavailable",
        "2026-02-30T12:34",
        "2026-10-14T12:60",
        "2026-10-14T12:34:60Z",
        "2026-10-14T12:34+24:00",
        "2026-10-14T12:34:",
    ] {
        assert_eq!(
            canonical_receipt_time(&json!(malformed)),
            None,
            "{malformed}"
        );
    }
    assert_eq!(canonical_receipt_time(&Value::Null), None);
}

#[test]
fn iso_week_dates_disambiguate_weekday_and_time_separator() {
    for (stamp, expected) in [
        ("2026-W42-12:34:00", Some("2026-10-12T12:34:00Z")),
        ("2026-W42-2-12:34:00", Some("2026-10-13T12:34:00Z")),
        ("2026-W42-2📘12:34:00", Some("2026-10-13T12:34:00Z")),
        ("2026W42-1234", Some("2026-10-12T12:34:00Z")),
        ("2026W422T12:34", Some("2026-10-13T12:34:00Z")),
        ("2026W42223:00", Some("2026-10-12T23:00:00Z")),
        ("2026W422023:00", Some("2026-10-13T23:00:00Z")),
        ("2026W4223:00", None),
        ("2026-W42-8T12:34", None),
        ("2026-W42-112:34:00", None),
    ] {
        assert_eq!(
            canonical_receipt_time(&json!(stamp)).as_deref(),
            expected,
            "{stamp}"
        );
    }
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
