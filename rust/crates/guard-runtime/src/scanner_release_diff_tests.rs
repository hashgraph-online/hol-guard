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

#[test]
fn task_coverage_retains_declaration_and_preserves_measured_absence() {
    let side = |declared: bool, observed: bool| {
        json!({
            "artifact": {"artifactKind":"plugin"},
            "declared": if declared { vec!["capability:tasks"] } else { vec![] },
            "observed": if observed {
                vec!["capability:tasks","transport:stdio"]
            } else {
                vec!["transport:stdio"]
            },
        })
    };
    for (declared, measured, reverse) in [
        (false, false, false),
        (false, true, false),
        (true, false, false),
        (true, true, false),
        (false, false, true),
        (true, false, true),
    ] {
        let positive = side(declared, true);
        let absent = side(false, false);
        let (now, old) = if reverse {
            (positive, absent)
        } else {
            (absent, positive)
        };
        let mut request = request_with(now, old);
        request["task_coverage"] =
            json!({"current_absence":!reverse&&measured,"baseline_absence":reverse&&measured});
        let output = compare(&to_vec(&request).unwrap()).unwrap();
        let reply: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            reply["capabilities"]["status"],
            if measured { "compared" } else { "unknown" }
        );
        assert_eq!(
            reply["status"],
            if declared || measured {
                "changed"
            } else {
                "unknown"
            }
        );
        assert_eq!(
            reply["capabilities"][if reverse { "added" } else { "removed" }],
            if declared || measured {
                json!(["capability:tasks"])
            } else {
                json!([])
            }
        );
        if !measured {
            assert_eq!(reply["reason"], "task_coverage_unavailable");
            assert!(String::from_utf8(output)
                .unwrap()
                .ends_with("\"reason\":\"task_coverage_unavailable\"}"));
        } else {
            assert!(reply.get("reason").is_none());
        }
    }
}

#[test]
fn task_comparison_rejects_untyped_absence_facts() {
    let side = json!({"artifact":{"artifactKind":"plugin"}});
    for coverage in [
        json!({"current_absence":true}),
        json!({"current_absence":1,"baseline_absence":false}),
        json!({"current_absence":false,"baseline_absence":false,"raw":"synthetic"}),
    ] {
        let mut request = request_with(side.clone(), side.clone());
        request["task_coverage"] = coverage;
        assert!(compare(&to_vec(&request).unwrap()).is_err());
    }
}
