use super::*;
use serde_json::{json, to_vec, Value};

fn request_with(current: Value, baseline: Value) -> Value {
    json!({
        "schema": WIRE_SCHEMA, "current": current, "baseline": baseline, "projection_unavailable": false
    })
}

#[test]
fn invalid_side_cannot_replay_any_other_side() {
    let request = request_with(
        json!({"artifact": null}),
        json!({"artifact": {"sourceRevision": "other-side", "artifactKind": "plugin", "securityScore": 73}}),
    );
    let reply = String::from_utf8(compare(&to_vec(&request).unwrap()).unwrap()).unwrap();
    assert!(!reply.contains("other-side"));
    assert!(reply.contains("invalid_universal_result"));
    assert!(compare(&vec![0; MAX_WIRE + 1]).is_err());
}

#[test]
fn changed_severity_does_not_also_add_or_remove_occurrences() {
    let finding = |severity: &str| Finding {
        rule: "sample-rule".into(),
        severity: severity.into(),
        path: Some("catalog/plugin.json".into()),
        line: Some(1),
    };
    let diff = finding_changes(
        vec![finding("low"), finding("low")],
        vec![finding("medium")],
    );
    assert!(diff.new.is_empty());
    assert!(diff.resolved.is_empty());
    assert_eq!(diff.severity_changed.len(), 1);
    assert_eq!(diff.severity_changed[0].from.get("medium"), Some(&1));
    assert_eq!(diff.severity_changed[0].to.get("low"), Some(&2));
}

#[test]
fn tool_inventory_requires_every_receipt_to_be_eligible() {
    let digest = "a".repeat(64);
    let receipt = |complete: bool| Receipt {
        stdio: true,
        complete,
        not_timed_out: true,
        redacted: true,
        tool_capabilities: Some(true),
        inventory: Some(digest.clone()),
    };
    let mut batch = [Behavior {
        verified: true,
        failed: false,
        redacted: true,
        receipts: Some(vec![Some(receipt(true))]),
    }];
    assert_eq!(tool_inventories(Some(&batch)), Some(vec![digest.as_str()]));
    batch[0].receipts = Some(vec![Some(receipt(true)), Some(receipt(false))]);
    assert_eq!(tool_inventories(Some(&batch)), None);
}
