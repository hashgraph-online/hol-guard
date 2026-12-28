//! What the relay resolves for a package call, and which store defers it.

use super::super::saved::tests::{binding, decide, guard_home};
// The rows only a store the tests write to carries, which Windows never reaches.
#[cfg(unix)]
use super::super::saved::tests::{decide_row, sync_state, Row};
use super::super::store;
use super::*;

use guard_command::package_intent_common::build_package_request_artifact;
use guard_command::package_intent_parser::parse_package_intent;
#[cfg(unix)]
use rusqlite::params;
use rusqlite::Connection;
use std::path::Path;

const HARNESS: &str = "codex";

/// The policy view the bound harness hydrates, with no override of its own, so
/// the composed action is the evaluation's.
fn view() -> HarnessView {
    let config = json!({
        "mode": "enforce",
        "default_action": "warn",
        "artifact_actions": Value::Null,
        "publisher_actions": Value::Null,
        "harness_actions": Value::Null,
        "risk_actions": {},
        "harness_risk_actions": {},
        "harness_postures": {},
        "security_level": "balanced",
        "protection_posture": "balanced",
        "protection_posture_explicit": false,
        "managed_locked_settings": [],
    });
    let config = config.as_object().expect("object").clone();
    let mut hash_config = config.clone();
    hash_config.insert("managed_policy_hash".to_owned(), json!("sha256:abc"));
    hash_config.insert("managed_policy_status".to_owned(), json!("enforced"));
    hash_config.insert("sandbox_analysis".to_owned(), json!("audit"));
    HarnessView {
        mode: "enforce".to_owned(),
        config,
        hash_config,
        layers: Vec::new(),
        layers_unavailable: false,
        receipt_redaction_level: None,
    }
}

fn artifact() -> GuardArtifact {
    let intent = parse_package_intent("npm install left-pad", None, None, None, None)
        .expect("the command carries an intent");
    build_package_request_artifact(HARNESS, &intent, "/home/dev/.mcp.json", "project")
}

/// The evaluation the package lane settles before the policy is resolved: a
/// package request the policy holds for review, which a saved allow is read
/// against (`evaluate_approval_reuse`).
fn evaluation() -> Map<String, Value> {
    json!({
        "bundle_version": Value::Null,
        "decision": "review",
        "enforcement": "enforce",
        "entitlement_state": Value::Null,
        "exception_id": Value::Null,
        "matched_rule_id": Value::Null,
        "packages": [{"name": "left-pad", "ecosystem": "npm"}],
        "policy_action": "review",
        "policy_version": "1",
        // Every reason the package lane settles is a mapping, which the
        // resolution's strict parse requires and whose first entry carries the
        // reuse evidence a saved approval adds.
        "reasons": [{"code": "package_request"}],
    })
    .as_object()
    .expect("object")
    .clone()
}

fn environment() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        ("HOME".to_owned(), "/home/dev".to_owned()),
    ])
}

/// The advisory cache the approval hash reads, which the real store always
/// carries and `seed_store` does not.
fn publisher_cache(connection: &Connection) {
    connection
        .execute_batch(
            "create table publisher_cache (publisher_key text primary key,
               payload_json text not null, updated_at text not null);",
        )
        .unwrap();
}

/// A home whose store holds the advisory cache and one saved row, so every
/// lookup reads the rows rather than finding nothing saved at all.
fn home(tag: &str) -> (std::path::PathBuf, Connection) {
    let (home, connection) = guard_home(tag);
    publisher_cache(&connection);
    decide(&connection, "artifact", "block", None, "approval-gate");
    (home, connection)
}

/// The directory the relaying process reports, as `resolve(strict=False)`
/// leaves it, so the scope token the package lane probes resolves under it
/// rather than deferring on a directory Python would rewrite.
fn process_cwd(home: &Path) -> String {
    std::fs::canonicalize(home)
        .expect("the home exists")
        .to_str()
        .expect("the path is text")
        .to_owned()
}

/// What the relay resolves for the package call, on the read-only snapshot.
fn resolve(home: &Path, evaluation: &Map<String, Value>) -> Result<PackagePolicy, &'static str> {
    resolve_audited(home, evaluation)?.0
}

/// `resolve`, with the audit events its lookups collected, which the relay
/// writes whether or not the resolution succeeds.
#[allow(clippy::type_complexity)]
fn resolve_audited(
    home: &Path,
    evaluation: &Map<String, Value>,
) -> Result<
    (
        Result<PackagePolicy, &'static str>,
        Vec<crate::policy_decision_lookup_op::AuditEvent>,
    ),
    &'static str,
> {
    let connection = store::open(home)?.expect("store");
    let saved = store::saved(&connection, &binding(), home.to_str().unwrap(), HARNESS)?
        .expect("saved rows");
    let environment = environment();
    let cwd = process_cwd(home);
    let resolved = package_policy(
        &saved,
        &view(),
        &artifact(),
        evaluation,
        "sha256:control",
        home.to_str().unwrap(),
        &ProcessFacts {
            environment: &environment,
            cwd: &cwd,
            home: "/home/dev",
        },
    );
    Ok((resolved, saved.into_audit()))
}

#[cfg(unix)]
#[test]
fn blood_update_does_not_offer_a_pending_package_claim() {
    const HARNESS: &str = "guard-cli";
    use crate::package_authority_op::{ResidentEvalDeps, ResidentSupplyChainStore};
    use guard_command::supply_chain_package_eval::evaluate_package_request_artifact;
    let (home, connection) = home("blood-update");
    let db = home.join("guard.db");
    let holder = ResidentEvalDeps::new(&db, &home);
    let store = ResidentSupplyChainStore::new(&db, &home);
    let _offline = crate::supply_chain_egress::deny_egress().unwrap();
    std::fs::write(home.join("package.blood"), r#"Package { name: "app", version: "1.0.0", deps: [Dep { name: "csv", source: .Git { url: "https://github.com/example/csv.git", tag: "v1.0.0" } }] }"#).unwrap();
    let intent = parse_package_intent("blood pkg update", Some(&home), None, None, None).unwrap();
    let request = build_package_request_artifact(HARNESS, &intent, "project.json", "project");
    let result = evaluate_package_request_artifact(
        &request,
        &store,
        &holder.as_deps(),
        Some(&home),
        None,
        false,
        false,
    )
    .unwrap();
    let mut prior = result.to_dict().as_object().unwrap().clone();
    assert_eq!(prior["decision"], "ask");
    let current = prior.clone();
    prior.insert("reasons".into(), json!([{"code":"package_request"}]));
    let resolve_call = |data: &Map<String, Value>| {
        let reader = store::open(&home).unwrap().unwrap();
        let saved = store::saved(&reader, &binding(), home.to_str().unwrap(), HARNESS)
            .unwrap()
            .unwrap();
        let cwd = process_cwd(&home);
        package_policy(
            &saved,
            &view(),
            &request,
            data,
            "sha256:control",
            home.to_str().unwrap(),
            &ProcessFacts {
                environment: &environment(),
                cwd: &cwd,
                home: &cwd,
            },
        )
        .unwrap()
    };
    let hash = resolve_call(&prior).artifact_hash;
    super::super::saved::tests::decide_for_harness(
        &connection,
        &Row {
            artifact_id: &request.artifact_id,
            artifact_hash: Some(&hash),
            action: "allow",
            ..Row::default()
        },
        HARNESS,
    );
    let row = resolve_call(&prior).reused_decision.unwrap();
    let native = |data: &Map<String, Value>| {
        let wire = json!({
            "schema":guard_contracts::PACKAGE_AUTHORITY_REQUEST_SCHEMA,
            "request_id":"update", "guard_home":home, "workspace_dir":home,
            "decision":row, "artifact_hash":hash, "artifact_id":request.artifact_id,
            "harness":HARNESS, "claim_saved_approval":true, "ignored_integrity":false,
            "daemon_authority":false, "evaluation":view_of(data, &RESOLVE_EVALUATION_FIELDS).unwrap()
        });
        let bytes = crate::package_policy_resolve_op::evaluate_package_policy_resolve(
            &serde_json::from_value(wire).unwrap(),
        )
        .unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()["payload"].clone()
    };
    assert_eq!(native(&prior)["claim"], "store");
    let response = native(&current);
    assert_eq!(response["reused"], false);
    assert!(response["claim"].is_null());
    assert_eq!(
        response["patch"]
            .get("policy_action")
            .unwrap_or(&current["policy_action"]),
        "require-reapproval"
    );
    let held = resolve_call(&current);
    assert_eq!(held.evaluation["decision"], "ask");
    assert!(held.evaluation["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "blood_update_resolution"));
    assert!(held.reused_decision.is_none());
    assert!(held.claim_disposition.is_none());
    assert!(resolve_call(&prior).reused_decision.is_some());

    // Expiry alone cannot make the earlier policy token speak for this update.
    let id = row["decision_id"].as_i64().unwrap();
    connection
        .execute(
            "update policy_decisions set
        expires_at='2099-01-01T00:00:00Z' where decision_id=?1",
            [id],
        )
        .unwrap();
    super::super::saved::tests::sign_test_policy(&connection, id);
    let stale = resolve_call(&current);
    assert!(stale.reused_decision.is_none());
    assert_ne!(hash, stale.artifact_hash);
    connection
        .execute(
            "update policy_decisions set artifact_hash=?1 where decision_id=?2",
            rusqlite::params![stale.artifact_hash, id],
        )
        .unwrap();
    super::super::saved::tests::sign_test_policy(&connection, id);
    let grant = resolve_call(&current);
    assert_eq!(grant.claim_disposition.as_deref(), Some("consumed"));
    let pending = grant.reused_decision.clone().unwrap();
    let bound = binding();
    let (state, key) = store::lookup_integrity(&bound).unwrap();
    let evidence =
        super::super::claim::integrity_evidence(&[pending.as_object().unwrap()], &state, key)
            .unwrap();
    assert!(crate::claim_reuse::claim_approval_reuse_decisions(
        &connection,
        &[pending],
        "2026-10-06T00:00:00Z",
        &evidence,
        &|_, _| Ok(true)
    )
    .unwrap());
    let remaining: i64 = connection
        .query_row(
            "select count(*) from policy_decisions where decision_id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(remaining, 0);
    let after = resolve_call(&current);
    assert!(after.reused_decision.is_none());
    assert_eq!(after.evaluation["decision"], "ask");
    assert!(guard_command::local_supply_chain::unresolved_blood_update(
        after.evaluation.get("reasons")
    ));
    super::super::package_claim::tests::check_update_claim(&request, &grant, &after);
    crate::package_protect_finalize_op::tests::check_update_finalizer(
        &request.artifact_id,
        &after.artifact_hash,
        &current,
        grant.claim_disposition.as_deref().unwrap(),
    );
}

#[cfg(unix)]
#[test]
fn a_saved_allow_for_the_bound_identity_is_reported_as_reused() {
    let (home, connection) = home("pkg-policy-allow");

    let miss = resolve(&home, &evaluation()).expect("the store is readable");
    assert!(miss.artifact_hash.starts_with("guard-approval-context:v1:"));
    assert!(miss.policy_workspace.is_some());
    assert!(miss.reused_decision.is_none());
    assert_eq!(miss.evaluation["packages"][0]["name"], "left-pad");

    // The durable artifact approval the proxy would read, bound to the token
    // the relay derived for this call.
    let artifact = artifact();
    decide_row(
        &connection,
        &Row {
            artifact_id: &artifact.artifact_id,
            artifact_hash: Some(&miss.artifact_hash),
            action: "allow",
            ..Row::default()
        },
    );
    let reused = resolve(&home, &evaluation()).expect("the store is readable");
    assert_eq!(reused.artifact_hash, miss.artifact_hash);
    assert_eq!(
        reused
            .reused_decision
            .as_ref()
            .and_then(|row| row["action"].as_str()),
        Some("allow")
    );
    assert_eq!(reused.evaluation["policy_action"], "allow");
    // Nothing was claimed: a relayed call reports the saved approval and the
    // row stays for the proxy to claim.
    assert_eq!(reused.claim_disposition.as_deref(), Some("retained"));
}

#[cfg(unix)]
#[test]
fn a_row_the_lookup_ignores_for_local_integrity_asks_for_reapproval() {
    let (home, connection) = home("pkg-policy-ignored");
    let hash = resolve(&home, &evaluation())
        .expect("the store is readable")
        .artifact_hash;

    let artifact = artifact();
    decide_row(
        &connection,
        &Row {
            artifact_id: &artifact.artifact_id,
            artifact_hash: Some(&hash),
            action: "allow",
            unsigned: true,
            ..Row::default()
        },
    );
    // The daemon's authority would ignore the same row, so the relay answers
    // the miss as Python does after it: the row is not reused and the call
    // asks again, so a replacement approval can settle it.
    let (resolved, audit) = resolve_audited(&home, &evaluation()).expect("the store is readable");
    let resolved = resolved.expect("an ignored row is answered in place");
    assert!(resolved.reused_decision.is_none());
    assert_ne!(resolved.evaluation["policy_action"], "allow");
    // The refusal the lookup recorded is kept, for the relay to write once
    // the snapshot is released.
    assert!(
        audit
            .iter()
            .any(|(name, _, _)| name == "policy_integrity_violation"),
        "{audit:?}"
    );
}

#[cfg(unix)]
#[test]
fn an_evaluation_the_proxy_would_not_send_defers() {
    let (home, _connection) = home("pkg-policy-evaluation");
    let mut incomplete = evaluation();
    incomplete.remove("packages");
    assert_eq!(resolve(&home, &incomplete).err(), Some(EVALUATION_INVALID));
}

#[cfg(unix)]
#[test]
fn a_cached_advisory_feed_leaves_the_approval_token_unchanged() {
    // A feed refresh alone must not void a saved approval, so the token
    // does not bind the cached bundle's feed snapshot.
    let (home, connection) = home("pkg-policy-feed");
    let without_feed = resolve(&home, &evaluation())
        .expect("the store is readable")
        .artifact_hash;

    connection
        .execute_batch(
            "create table guard_supply_chain_bundle_cache (workspace_id text primary key,
               response_json text not null, cached_at text not null);",
        )
        .unwrap();
    sync_state(
        &connection,
        "oauth_local_credentials",
        &json!({"workspace_id": "ws-1"}).to_string(),
    );
    connection
        .execute(
            "insert into guard_supply_chain_bundle_cache (workspace_id, response_json, cached_at)
             values (?1, ?2, ?3)",
            params![
                "ws-1",
                json!({"bundle": {"feedSnapshotHash": "sha256:feed"}}).to_string(),
                "2026-01-01T00:00:00+00:00"
            ],
        )
        .unwrap();

    let with_feed = resolve(&home, &evaluation())
        .expect("the store is readable")
        .artifact_hash;
    assert_eq!(with_feed, without_feed);
}

#[test]
fn the_metadata_the_context_binds_is_read_by_type() {
    let facts = metadata_facts(&json!({
        "package_manager": "npm",
        "package_executable": 7,
        "flags": ["--force", 3, Value::Null],
        "manifest_paths": "package.json",
    }));
    assert_eq!(facts.package_manager.as_deref(), Some("npm"));
    // A key of the wrong type is read as absent, never coerced.
    assert_eq!(facts.package_executable, None);
    assert_eq!(facts.flags, vec!["--force".to_owned()]);
    assert!(facts.manifest_paths.is_empty());
    assert!(facts.lockfile_paths.is_empty());
}

#[cfg(unix)]
#[test]
fn a_malformed_cached_bundle_defers_like_the_proxy() {
    let (home, connection) = home("pkg-policy-feed-malformed");
    connection
        .execute_batch(
            "create table guard_supply_chain_bundle_cache (workspace_id text primary key,
               response_json text not null, cached_at text not null);",
        )
        .unwrap();
    sync_state(
        &connection,
        "oauth_local_credentials",
        &json!({"workspace_id": "ws-1"}).to_string(),
    );
    connection
        .execute(
            "insert into guard_supply_chain_bundle_cache (workspace_id, response_json, cached_at)
             values (?1, ?2, ?3)",
            params!["ws-1", "{not json", "2026-01-01T00:00:00+00:00"],
        )
        .unwrap();

    // `get_supply_chain_bundle` raises on this row, so the proxy fails before
    // composing a token and this lane defers the same way.
    assert_eq!(resolve(&home, &evaluation()).err(), Some(RESOLVE_FAILED));
}

#[cfg(unix)]
#[test]
fn a_malformed_credential_payload_defers() {
    let (home, connection) = home("pkg-policy-credentials-malformed");
    sync_state(&connection, "oauth_local_credentials", "{not json");
    assert_eq!(resolve(&home, &evaluation()).err(), Some(RESOLVE_FAILED));
}

#[cfg(unix)]
#[path = "mcp_relay_decide_blood_policy_tests.rs"]
mod blood_policy_tests;
