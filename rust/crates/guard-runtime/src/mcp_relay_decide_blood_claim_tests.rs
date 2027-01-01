//! Blood-only post-claim evidence controls.

use super::*;

#[test]
fn blood_postclaim_requires_the_real_consumed_exact_package_row() {
    let mut spent = claimed();
    let mut artifact = artifact();
    artifact.metadata =
        json!({"package_manager": "blood", "intent_kind": "sync", "notes": ["blood pkg update"]});
    let mut policy = policy("require-reapproval");
    policy.current_action = GuardAction::RequireReapproval;
    policy.evaluation.insert(
        "reasons".to_owned(),
        json!([{"code": "blood_update_resolution"}]),
    );
    policy.artifact_hash =
        crate::context_digest::build_context_token(&guard_contracts::ContextDigestComponentsV1 {
            identity: json!({"package": "blood"}),
            content: json!({"workspace": "synthetic"}),
            capabilities: json!({}),
            policy: json!({}),
            sandbox: json!({}),
            extension_control_digest: String::new(),
        })
        .unwrap();
    spent.package_digest = policy.artifact_hash.clone();
    spent.package = Some(
        json!({
            "decision_id": 7, "source": "approval-gate", "scope": "artifact", "action": "allow",
            "expires_at": "2026-01-02T00:00:00Z", "artifact_id": artifact.artifact_id,
            "artifact_hash": policy.artifact_hash
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let fresh_tool = resolved(Some(&spent.tool_artifact_hash));
    let context = tool_context(&spent, &fresh_tool).unwrap();
    let facts = package_facts(&spent, &artifact, &policy, &fresh_tool.decision).unwrap();
    assert!(consumed_blood_update(&spent, &artifact, &policy));
    let ordinary = super::super::super::package_postclaim::postclaim(
        &fresh_tool.decision,
        context.clone(),
        true,
        || Ok(facts.clone()),
    )
    .unwrap();
    assert!(matches!(
        ordinary.decided,
        Decided::Package(PackageRoute::QueuePackage { .. })
    ));
    let specialized = super::super::super::package_postclaim::postclaim_with_consumed_blood(
        &fresh_tool.decision,
        context,
        true,
        || Ok((facts, consumed_blood_update(&spent, &artifact, &policy))),
    )
    .unwrap();
    assert!(matches!(
        specialized.decided,
        Decided::Package(PackageRoute::Forward { .. })
    ));
    assert!(specialized
        .append
        .iter()
        .any(|reason| reason["claim_disposition"] == "consumed"));

    let mut retained = spent.clone();
    retained.package_disposition = Some(Disposition::Retained);
    assert!(!consumed_blood_update(&retained, &artifact, &policy));
    let mut missing = spent.clone();
    missing.package = None;
    assert!(!consumed_blood_update(&missing, &artifact, &policy));
    // An integrity/context/claim rejection may appear after the artifact
    // digest was computed. A successful old claim must not erase that floor.
    for code in [
        "approval_reuse_integrity_failure",
        "approval_reuse_identity_changed",
        "approval_reuse_claim_failed",
    ] {
        policy.evaluation.insert(
            "reasons".to_owned(),
            json!([
                {"code": "blood_update_resolution"},
                {"code": "saved_package_approval", "approval_reuse": {
                    "action": "require-reapproval", "current_action": "require-reapproval",
                    "original_current_type": "str", "saved_action": "allow", "should_claim": false,
                    "reason_code": "approval_reuse_reapproval_required", "status": "rejected"
                }},
                {"code": "saved_package_approval", "approval_reuse": {
                    "action": "require-reapproval", "current_action": "require-reapproval",
                    "original_current_type": "str", "saved_action": "allow", "should_claim": false,
                    "reason_code": code, "status": "rejected"
                }}
            ]),
        );
        let context = tool_context(&spent, &fresh_tool).unwrap();
        assert!(!consumed_blood_update(&spent, &artifact, &policy));
        let rejected = super::super::super::package_postclaim::postclaim_with_consumed_blood(
            &fresh_tool.decision,
            context,
            true,
            || {
                Ok((
                    package_facts(&spent, &artifact, &policy, &fresh_tool.decision)?,
                    consumed_blood_update(&spent, &artifact, &policy),
                ))
            },
        )
        .unwrap();
        assert!(matches!(
            rejected.decided,
            Decided::Package(PackageRoute::QueuePackage { .. })
        ));
    }
    for malformed in [
        Value::Null,
        json!(false),
        json!({}),
        json!({"status": "rejected", "reason_code": "approval_reuse_reapproval_required"}),
    ] {
        policy.evaluation.insert(
            "reasons".to_owned(),
            json!([
                {"code": "blood_update_resolution"},
                {"code": "saved_package_approval", "approval_reuse": malformed}
            ]),
        );
        assert!(!consumed_blood_update(&spent, &artifact, &policy));
    }
    for floor in ["block", "sandbox-required"] {
        policy.evaluation.insert(
            "reasons".to_owned(),
            json!([
                {"code": "blood_update_resolution"},
                {"code": "saved_package_approval", "approval_reuse": {
                    "action": floor, "current_action": floor, "original_current_type": "str",
                    "saved_action": "allow", "should_claim": false,
                    "reason_code": "approval_reuse_integrity_failure", "status": "rejected"
                }}
            ]),
        );
        let facts = package_facts(&spent, &artifact, &policy, &fresh_tool.decision).unwrap();
        assert_eq!(facts.facts.policy_action, floor);
        assert!(!consumed_blood_update(&spent, &artifact, &policy));
    }
    for field in ["current_action", "saved_action"] {
        for floor in ["block", "sandbox-required"] {
            let mut contradiction = json!({
                "action": "allow", "current_action": "review", "original_current_type": "str",
                "reason_code": "approval_reuse_accepted", "saved_action": "allow",
                "should_claim": true, "status": "accepted"
            });
            contradiction[field] = json!(floor);
            policy.evaluation.insert(
                "reasons".to_owned(),
                json!([
                    {"code": "blood_update_resolution"},
                    {"code": "saved_package_approval", "approval_reuse": contradiction}
                ]),
            );
            let facts = package_facts(&spent, &artifact, &policy, &fresh_tool.decision).unwrap();
            assert_eq!(facts.facts.policy_action, floor);
            assert!(!consumed_blood_update(&spent, &artifact, &policy));
        }
    }
    policy.artifact_hash = "different".to_owned();
    assert!(!consumed_blood_update(&spent, &artifact, &policy));
}
