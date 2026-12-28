//! Unresolved Blood package approvals are fresh-only at the artifact hook.

use super::*;

#[test]
fn blood_updates_revalidate_only_consumed_package_approval() {
    for (disposition, expected) in [("retained", "settled"), ("consumed", "revalidate")] {
        let mut facts = first_fact(|facts| {
            !is_tool(facts)
                && facts["current_action"] == "require-reapproval"
                && facts["claim_saved_approval"] == true
                && facts["stored"]["action"] != "block"
                && facts["lookup"]["reasons"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|reason| {
                        reason["code"] == "saved_package_approval"
                            && reason["approval_claim_disposition"] == disposition
                    })
        });
        facts["lookup"]["reasons"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "code": "blood_update_resolution"
            }));
        let answer = plan(&facts);
        assert_eq!(answer["effect"], expected, "{facts}");
        if disposition == "retained" {
            assert_eq!(answer["policy_action"], "require-reapproval");
            assert_eq!(answer["approval_reuse"]["status"], "rejected");
        } else {
            assert_eq!(answer["package_approval_consumed"], true);
            assert_eq!(answer["trusted_request_override"], false);
            facts["lookup"]["reasons"].as_array_mut().unwrap().push(json!({
                "code": "approval_reuse_integrity_failure",
                "approval_reuse": {
                    "action": "require-reapproval", "current_action": "review",
                    "original_current_type": "str", "status": "rejected", "saved_action": "allow",
                    "should_claim": false, "reason_code": "approval_reuse_integrity_failure"
                }
            }));
            let refused = plan(&facts);
            assert_eq!(refused["effect"], "settled");
            assert_eq!(refused["policy_action"], "require-reapproval");
        }
    }
}

#[test]
fn blood_updates_do_not_use_generic_trusted_or_workflow_claims() {
    let mut facts = first_fact(|facts| {
        facts["trusted_override"].is_object()
            && facts["stored"].is_object()
            && facts["stored"]["action"] == "allow"
            && facts["claimed"].is_null()
    });
    facts["lookup"] = json!({
        "mode": "package",
        "reasons": [{"code": "blood_update_resolution"}],
        "evaluation_policy_action": "require-reapproval"
    });
    facts["current_action"] = json!("require-reapproval");
    facts["remembered_rule_rejected"] = json!(false);
    let unclaimed = plan(&facts);
    assert_eq!(unclaimed["effect"], "settled");
    assert_eq!(unclaimed["policy_action"], "require-reapproval");
    assert!(!claims_an_override(&unclaimed));

    let claimed = first_fact(|facts| facts["claimed"].is_object());
    facts["claimed"] = claimed["claimed"].clone();
    facts["claimed"]["token_validation_reason"] = Value::Null;
    facts["claimed"]["post_claim_refresh_failed"] = json!(false);
    facts["claimed"]["workflow_capability_required"] = json!(false);
    facts["claimed"]["claimed_package_approval_consumed"] = json!(false);
    facts["claimed"]["claimed_trusted_request_override"] = json!(true);
    facts["claimed"]["workflow_authorization_claimed"] = json!(true);
    let generic = plan(&facts);
    assert_eq!(generic["policy_action"], "require-reapproval");

    facts["claimed"]["claimed_trusted_request_override"] = json!(false);
    facts["claimed"]["workflow_authorization_claimed"] = json!(false);
    facts["claimed"]["claimed_package_approval_consumed"] = json!(true);
    let one_time = plan(&facts);
    assert_eq!(one_time["policy_action"], "allow");

    facts["current_action"] = json!("block");
    assert_eq!(plan(&facts)["policy_action"], "block");
}

#[test]
fn blood_updates_without_saved_authority_keep_fresh_review() {
    let mut facts = first_fact(|facts| {
        !is_tool(facts)
            && facts["stored"].is_null()
            && facts["claimed"].is_null()
            && facts["trusted_override"].is_null()
            && facts["remembered_rule_rejected"] == false
    });
    facts["lookup"] = json!({
        "mode": "package", "reasons": [{"code": "blood_update_resolution"}],
        "evaluation_policy_action": "review"
    });
    facts["current_action"] = json!("review");
    let answer = plan(&facts);
    assert_eq!(answer["effect"], "settled");
    assert_eq!(answer["policy_action"], "review");

    facts["lookup"]["reasons"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "code": "approval_reuse_no_saved_decision",
            "approval_reuse": {
                "action": "review", "current_action": "review", "original_current_type": "str",
                "reason_code": "approval_reuse_no_saved_decision", "should_claim": false,
                "status": "not-applicable"
            }
        }));
    assert_eq!(plan(&facts)["policy_action"], "review");

    facts["remembered_rule_rejected"] = json!(true);
    assert_eq!(plan(&facts)["policy_action"], "require-reapproval");
}

#[test]
fn blood_consumed_legacy_claim_never_ignores_later_malformed_evidence() {
    let mut facts = first_fact(|facts| {
        !is_tool(facts)
            && facts["current_action"] == "require-reapproval"
            && facts["claim_saved_approval"] == true
            && facts["stored"]["action"] != "block"
            && facts["lookup"]["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| {
                    reason["code"] == "saved_package_approval"
                        && reason["approval_claim_disposition"] == "consumed"
                })
    });
    facts["lookup"]["reasons"]
        .as_array_mut()
        .unwrap()
        .push(json!({"code": "blood_update_resolution"}));
    assert_eq!(plan(&facts)["effect"], "revalidate");

    let accepted = json!({
        "action": "allow", "current_action": "review", "original_current_type": "str",
        "reason_code": "approval_reuse_accepted", "saved_action": "allow",
        "should_claim": true, "status": "accepted",
    });
    let mut prior_valid = facts.clone();
    prior_valid["lookup"]["reasons"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "code": "saved_package_approval", "approval_reuse": accepted
        }));
    assert_eq!(plan(&prior_valid)["effect"], "revalidate");

    let mut unknown = accepted.clone();
    unknown["reason_code"] = json!("new-unrecognized-code");
    let mut contradictory = accepted.clone();
    contradictory["should_claim"] = json!(false);
    let mut missing = accepted;
    missing.as_object_mut().unwrap().remove("current_action");
    for malformed in [
        Value::Null,
        json!(true),
        json!([]),
        json!({}),
        unknown,
        contradictory,
        missing,
    ] {
        let mut case = facts.clone();
        case["lookup"]["reasons"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "code": "saved_package_approval", "approval_reuse": malformed
            }));
        let answer = plan(&case);
        assert_eq!(answer["effect"], "settled");
        assert_eq!(answer["policy_action"], "require-reapproval");
        assert_eq!(
            answer["approval_reuse"]["reason_code"],
            "approval_reuse_integrity_failure"
        );
    }

    for field in ["current_action", "saved_action"] {
        for floor in ["block", "sandbox-required"] {
            let mut case = facts.clone();
            let mut contradiction = json!({
                "action": "allow", "current_action": "review", "original_current_type": "str",
                "reason_code": "approval_reuse_accepted", "saved_action": "allow",
                "should_claim": true, "status": "accepted",
            });
            contradiction[field] = json!(floor);
            case["lookup"]["reasons"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "code": "saved_package_approval", "approval_reuse": contradiction
                }));
            let answer = plan(&case);
            assert_eq!(answer["effect"], "settled");
            assert_eq!(answer["policy_action"], floor);
        }
    }

    let mut blocked = facts;
    blocked["lookup"]["reasons"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "code": "saved_package_block",
            "approval_reuse": {
                "action": "block", "current_action": "review", "original_current_type": "str",
                "reason_code": "approval_reuse_saved_block", "saved_action": "block",
                "should_claim": false, "status": "accepted",
            }
        }));
    let answer = plan(&blocked);
    assert_eq!(answer["effect"], "settled");
    assert_eq!(answer["policy_action"], "block");
}

#[test]
fn unclaimed_legacy_saved_allow_is_not_a_fresh_blood_review() {
    let mut facts = first_fact(|facts| {
        !is_tool(facts)
            && facts["current_action"] == "review"
            && facts["lookup"]["evaluation_policy_action"] == "review"
            && facts["claim_saved_approval"] == false
            && facts["stored"].is_null()
            && facts["claimed"].is_null()
            && facts["lookup"]["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| {
                    reason["code"] == "saved_package_approval"
                        && reason.get("approval_reuse").is_none()
                })
    });
    facts["lookup"]["reasons"]
        .as_array_mut()
        .unwrap()
        .push(json!({"code": "blood_update_resolution"}));
    let answer = plan(&facts);
    assert_eq!(answer["effect"], "settled");
    assert_eq!(answer["policy_action"], "require-reapproval");
    assert_eq!(answer["approval_reuse"]["status"], "rejected");
    assert_eq!(answer["approval_reuse"]["should_claim"], false);
}
