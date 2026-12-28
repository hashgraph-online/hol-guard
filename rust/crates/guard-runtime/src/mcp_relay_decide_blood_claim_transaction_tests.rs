//! An exact signed synthetic row is consumed in the real relay transaction.

use super::*;
use crate::claim_reuse::{claim_approval_reuse_decisions_then, ClaimEvidence};
use crate::claim_reuse_binding::evidence_is_bound;
use crate::package_policy_resolve_op::{resolve_unclaimed, resolve_unclaimed_resolution};
use crate::policy_decision_lookup_op::{
    evaluate_non_consuming_deferred, policy_row_to_json, tests::seed_store, POLICY_LOOKUP_COLUMNS,
};
use guard_contracts::{
    ClaimEvidenceBindingV1, PackagePolicyResolveRequestV1, PolicyDecisionLookupRequestV1,
};
use rusqlite::{params, Connection};

const NOW: &str = "2030-01-01T00:00:00+00:00";
const KEY: [u8; 32] = [7; 32];

fn seed(connection: &Connection, artifact: &GuardArtifact, digest: &str, key_id: &str, bad: bool) {
    connection.execute(
        "insert into policy_decisions
         (decision_id,harness,scope,artifact_id,action,artifact_hash,source,created_at,updated_at,expires_at)
         values (1,'codex','artifact',?1,'allow',?2,'approval-gate',
                 '2029-01-01T00:00:00+00:00','2029-01-01T00:00:00+00:00','2031-01-01T00:00:00+00:00')",
        params![artifact.artifact_id, digest],
    ).unwrap();
    let row = connection
        .query_row(
            &format!("select {POLICY_LOOKUP_COLUMNS} from policy_decisions where decision_id = 1"),
            [],
            policy_row_to_json,
        )
        .unwrap();
    let signed = guard_policy_snapshot::policy_integrity::sign_local_policy_row(
        &row,
        &KEY,
        key_id,
        "2029-01-01T00:00:00+00:00",
        1,
    )
    .unwrap();
    connection
        .execute(
            "update policy_decisions set integrity_version=?1, integrity_generation=?2,
         payload_hash=?3, payload_mac=?4, integrity_key_id=?5, signed_at=?6 where decision_id=1",
            params![
                signed["integrity_version"].as_i64(),
                signed["integrity_generation"].as_i64(),
                signed["payload_hash"].as_str(),
                signed["payload_mac"].as_str(),
                signed["integrity_key_id"].as_str(),
                signed["signed_at"].as_str(),
            ],
        )
        .unwrap();
    if bad {
        // A lower-priority genuinely unsigned row is exposed only after the
        // exact newer row is consumed, with the exact same artifact digest.
        connection.execute(
            "insert into policy_decisions
             (decision_id,harness,scope,artifact_id,action,artifact_hash,source,created_at,updated_at)
             values (2,'codex','artifact',?1,'allow',?2,'approval-gate',
                     '2028-01-01T00:00:00+00:00','2028-01-01T00:00:00+00:00')",
            params![artifact.artifact_id, digest],
        ).unwrap();
    }
}

#[test]
fn real_consuming_transaction_does_not_forward_a_fresh_integrity_rejection() {
    for bad in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("guard.db");
        seed_store(&store);
        let connection = Connection::open(&store).unwrap();
        let key_id = format!(
            "policy-integrity:{}",
            &guard_policy_snapshot::digest_bytes(&KEY)[..16]
        );
        let state = json!({
            "backend": "encrypted-file", "mode": "protected", "generation": 1,
            "enforcement": "enforce", "degraded_reasons": [], "key_id": key_id,
        });
        connection.execute_batch(
            "create table sync_state (state_key text primary key, payload_json text not null);
             create table guard_devices (
               device_key text primary key, installation_id text not null, device_label text not null
             );
             insert into guard_devices values ('local-device', 'install-1', 'laptop');",
        ).unwrap();
        connection
            .execute(
                "insert into sync_state (state_key,payload_json) values ('policy_integrity',?1)",
                params![state.to_string()],
            )
            .unwrap();
        let mut artifact = artifact();
        artifact.artifact_id = format!("{}:project:package-request:csv", artifact.harness);
        artifact.metadata = json!({"package_manager": "blood", "intent_kind": "sync", "notes": ["blood pkg update"]});
        let mut policy = policy("require-reapproval");
        policy.current_action = GuardAction::RequireReapproval;
        policy.evaluation.insert(
            "reasons".to_owned(),
            json!([{"code": "blood_update_resolution"}]),
        );
        policy.artifact_hash = crate::context_digest::build_context_token(
            &guard_contracts::ContextDigestComponentsV1 {
                identity: json!({"package": "blood"}),
                content: json!({"workspace": "synthetic"}),
                capabilities: json!({}),
                policy: json!({}),
                sandbox: json!({}),
                extension_control_digest: String::new(),
            },
        )
        .unwrap();
        seed(&connection, &artifact, &policy.artifact_hash, &key_id, bad);
        let lookup = PolicyDecisionLookupRequestV1 {
            schema: guard_contracts::POLICY_DECISION_LOOKUP_REQUEST_SCHEMA.to_owned(),
            request_id: "blood-lookup".to_owned(),
            store_path: store.to_string_lossy().into_owned(),
            guard_home: home.path().to_string_lossy().into_owned(),
            harness: artifact.harness.clone(),
            artifact_id: Some(artifact.artifact_id.clone()),
            artifact_hash: Some(policy.artifact_hash.clone()),
            workspace: None,
            publisher: None,
            now: NOW.to_owned(),
            runtime_exact_match_context: None,
            consume_one_shot: false,
            local_once_only: false,
            integrity_state: Some(state.clone()),
            integrity_key_b64: Some("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc".to_owned()),
            integrity_key_id: Some(key_id.clone()),
            local_once_integrity_key_b64: None,
            local_once_integrity_key_id: None,
            policy_bundle_decision_identities: None,
            exception_workspace: None,
            cloud_exception_bundle: Default::default(),
            probe_groups: None,
            portable_workspace: None,
            evidence_binding: None,
        };
        let first = evaluate_non_consuming_deferred(&lookup, &connection, &mut Vec::new()).unwrap();
        let row = first["decision"].as_object().unwrap().clone();
        assert_eq!(row["decision_id"], 1);
        // Exercise the relay lookup before the transaction. A row that can
        // be spent must first survive the unclaimed policy resolution.
        let before: PackagePolicyResolveRequestV1 = serde_json::from_value(json!({
            "schema": guard_contracts::PACKAGE_AUTHORITY_REQUEST_SCHEMA,
            "request_id": "blood-preclaim", "guard_home": lookup.guard_home,
            "evaluation": {"policy_action": "require-reapproval",
                "reasons": policy.evaluation["reasons"], "packages": []},
            "harness": artifact.harness, "artifact_id": artifact.artifact_id,
            "artifact_hash": policy.artifact_hash, "workspace_dir": "/work",
            "policy_workspaces": [], "claim_saved_approval": false, "decision": row,
            "current_action": "require-reapproval", "ignored_integrity": false,
            "daemon_authority": false,
        }))
        .unwrap();
        let pending = resolve_unclaimed_resolution(&before).unwrap();
        assert!(pending.reused);
        assert_eq!(pending.claim_disposition.as_deref(), Some("consumed"));
        for field in [
            "integrity_status",
            "harness",
            "artifact_hash",
            "artifact_id",
        ] {
            let mut mismatched = before.clone();
            mismatched.decision.as_mut().unwrap()[field] = json!("different");
            assert!(
                !resolve_unclaimed_resolution(&mismatched).unwrap().reused,
                "{field}"
            );
        }
        assert_eq!(
            crate::approval_proof_op::claim_disposition(&row),
            Some(Disposition::Consumed)
        );
        let mut spent = claimed();
        spent.package_artifact_id = artifact.artifact_id.clone();
        spent.package_digest = policy.artifact_hash.clone();
        spent.package = Some(row.clone());
        let fresh_tool = resolved(Some(&spent.tool_artifact_hash));
        let evidence = ClaimEvidence {
            integrity_state: Some(&state),
            integrity_key: Some(&KEY),
            integrity_key_id: Some(&key_id),
            local_once_key: None,
            local_once_key_id: None,
            policy_bundle_identities: None,
        };
        let binding = ClaimEvidenceBindingV1::default();
        let outcome = claim_approval_reuse_decisions_then(
            &connection, &[Value::Object(row)], NOW, &evidence,
            &|connection, members| evidence_is_bound(connection, members, &evidence, Some(&binding)),
            false, &mut |connection| {
                let remaining: i64 = connection.query_row(
                    "select count(*) from policy_decisions where decision_id=1", [], |row| row.get(0),
                )?;
                assert_eq!(remaining, 0);
                let fresh = evaluate_non_consuming_deferred(&lookup, connection, &mut Vec::new()).unwrap();
                assert!(fresh["decision"].is_null());
                assert_eq!(!fresh["ignored_local_integrity"].is_null(), bad);
                let work = policy.evaluation.clone();
                let request: PackagePolicyResolveRequestV1 = serde_json::from_value(json!({
                    "schema": guard_contracts::PACKAGE_AUTHORITY_REQUEST_SCHEMA,
                    "request_id": "blood-resolve", "guard_home": lookup.guard_home,
                    "evaluation": {"policy_action": work["policy_action"], "reasons": work["reasons"], "packages": work["packages"]},
                    "harness": artifact.harness, "artifact_id": artifact.artifact_id,
                    "artifact_hash": policy.artifact_hash, "workspace_dir": "/work",
                    "policy_workspaces": [], "claim_saved_approval": false,
                    "current_action": "require-reapproval", "ignored_integrity": bad,
                    "daemon_authority": false,
                })).unwrap();
                policy.evaluation.extend(resolve_unclaimed(&request).unwrap());
                let permitted = consumed_blood_update(&spent, &artifact, &policy);
                assert_eq!(permitted, !bad);
                let context = tool_context(&spent, &fresh_tool).unwrap();
                let result = super::super::super::package_postclaim::postclaim_with_consumed_blood(
                    &fresh_tool.decision, context, true,
                    || Ok((package_facts(&spent, &artifact, &policy, &fresh_tool.decision)?, permitted)),
                ).unwrap();
                let forward = matches!(result.decided, Decided::Package(PackageRoute::Forward { .. }));
                assert_eq!(forward, !bad);
                Ok(Some(forward))
            },
        ).unwrap();
        assert_eq!(outcome, Some(!bad));
        assert!(connection.is_autocommit());
        let remaining: i64 = connection
            .query_row(
                "select count(*) from policy_decisions where decision_id=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining, 0);
    }
}
