//! What a claimed saved package approval reports back to the caller.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::local_supply_chain::{
    apply_stored_package_policy_override, final_package_protect_authority, ApprovalContextApi,
    PackageEvalApi, PackageIntentParserApi, PackageProtectAuthority, PackageRequestEvaluation,
    PathSupportApi, PolicyDecisionLookup, RuntimeLaunchIdentityApi, SupplyChainStore,
    LOCAL_SUPPLY_CHAIN_HARNESS,
};
use crate::package_execution_context::PackageExecutionContext;
use crate::package_intent_common::{
    build_package_request_artifact, GuardArtifact, PackageIntent, PackageIntentTarget,
};

const ARTIFACT_HASH: &str = "guard-approval-context:v1:abc";

#[path = "local_supply_chain_saved_claim_fixture.rs"]
mod fixture;
use fixture::{SavedApprovalStore, Seams};

fn artifact() -> GuardArtifact {
    GuardArtifact {
        artifact_id: "codex:package-request:npm:left-pad".to_string(),
        name: "package-request".to_string(),
        harness: "codex".to_string(),
        artifact_type: "package-request".to_string(),
        source_scope: "workspace".to_string(),
        config_path: "/tmp/proj/.mcp.json".to_string(),
        command: None,
        args: Vec::new(),
        url: None,
        transport: None,
        publisher: None,
        metadata: json!({}),
        runtime_private_metadata: json!({}),
    }
}

fn evaluation() -> PackageRequestEvaluation {
    PackageRequestEvaluation::new(json!({
        "decision": "review",
        "policy_action": "review",
        "packages": [{"name": "left-pad", "ecosystem": "npm"}],
        "reasons": ["package request"],
    }))
}

const NOW: &str = "2026-01-01T00:00:00+00:00";

/// One lookup the store was asked for: harness, artifact id, artifact hash and
/// workspace identity.
type RecordedLookup = (String, String, Option<String>, String);

/// The evaluation the override resolves, the rows the store was asked to claim
/// while resolving it, and the lookups it was asked for.
fn resolve_recording(
    decision: Option<Value>,
    claim_succeeds: bool,
) -> (
    PackageRequestEvaluation,
    Vec<(Value, String)>,
    Vec<RecordedLookup>,
) {
    let store = SavedApprovalStore {
        home: PathBuf::from("/tmp/guard-home"),
        decision,
        claim_succeeds,
        claimed: RefCell::new(Vec::new()),
        looked_up: RefCell::new(Vec::new()),
        lookup_error: None,
        events: RefCell::new(Vec::new()),
        lookup_calls: RefCell::new(0),
        fail_lookup_after: None,
        later_decision: None,
        refused_claims: RefCell::new(0),
        later_revision_moves: false,
        approval_request: None,
    };
    let seams = Seams;
    let resolved = apply_stored_package_policy_override(
        &evaluation(),
        &store,
        &artifact(),
        ARTIFACT_HASH,
        Path::new("/tmp/proj"),
        NOW,
        None,
        None,
        true,
        &seams,
        &seams,
        &seams,
        &seams,
    )
    .evaluation;
    let claimed = store.claimed.borrow().clone();
    let looked_up = store.looked_up.borrow().clone();
    (resolved, claimed, looked_up)
}

fn resolve_with_claim(
    decision: Option<Value>,
    claim_succeeds: bool,
) -> (PackageRequestEvaluation, Vec<(Value, String)>) {
    let (resolved, claimed, _) = resolve_recording(decision, claim_succeeds);
    (resolved, claimed)
}

fn resolve(decision: Option<Value>) -> PackageRequestEvaluation {
    resolve_with_claim(decision, true).0
}

#[test]
fn a_claimed_saved_approval_rewrites_the_evaluation() {
    let row = json!({
        "decision_id": 7,
        "action": "allow",
        "artifact_hash": ARTIFACT_HASH,
    });
    let (claimed, claims) = resolve_with_claim(Some(row.clone()), true);
    // The row the evaluation reports as approved is the row the store was
    // asked to claim, at the resolution's own timestamp.
    assert_eq!(claims, vec![(row, NOW.to_string())]);
    assert_eq!(claimed.policy_action().as_deref(), Some("allow"));
    assert_eq!(claimed.decision_value(), "allow");
    assert_eq!(claimed.value["saved_approval_applied"], json!(true));
    assert_eq!(claimed.value["saved_approval_decision_id"], json!(7));
    // The rest of the evaluation is carried through untouched.
    assert_eq!(claimed.value["packages"][0]["name"], "left-pad");
}

#[test]
fn a_refused_claim_leaves_the_review_verdict_standing() {
    let row = json!({
        "decision_id": 7,
        "action": "allow",
        "artifact_hash": ARTIFACT_HASH,
    });
    let (unchanged, claims) = resolve_with_claim(Some(row.clone()), false);
    assert_eq!(claims, vec![(row, NOW.to_string())]);
    // Another caller took the single-use row, so it is not reported as an
    // approval the way a claimed row is.
    assert_eq!(unchanged.policy_action().as_deref(), Some("review"));
    assert_eq!(unchanged.decision_value(), "review");
    assert_eq!(unchanged.value.get("saved_approval_applied"), None);
    assert_eq!(unchanged.value.get("saved_approval_decision_id"), None);
}

#[test]
fn a_saved_row_for_another_content_hash_leaves_the_evaluation_alone() {
    let (unchanged, claims) = resolve_with_claim(
        Some(json!({
            "decision_id": 7,
            "action": "allow",
            "artifact_hash": "guard-approval-context:v1:other",
        })),
        true,
    );
    // A row for other content is never claimed at all.
    assert!(claims.is_empty());
    assert_eq!(unchanged.policy_action().as_deref(), Some("review"));
    assert_eq!(unchanged.value.get("saved_approval_applied"), None);
}

#[test]
fn no_saved_row_leaves_the_evaluation_alone() {
    let unchanged = resolve(None);
    assert_eq!(unchanged.policy_action().as_deref(), Some("review"));
    assert_eq!(unchanged.value.get("saved_approval_applied"), None);
}

#[test]
fn a_failed_lookup_keeps_the_review_and_records_its_code() {
    let store = SavedApprovalStore {
        home: PathBuf::from("/tmp/guard-home"),
        decision: Some(json!({
            "decision_id": 7,
            "action": "allow",
            "artifact_hash": ARTIFACT_HASH,
        })),
        claim_succeeds: true,
        claimed: RefCell::new(Vec::new()),
        looked_up: RefCell::new(Vec::new()),
        lookup_error: Some("native_policy_decision_lookup_query_failed".to_string()),
        events: RefCell::new(Vec::new()),
        lookup_calls: RefCell::new(0),
        fail_lookup_after: None,
        later_decision: None,
        refused_claims: RefCell::new(0),
        later_revision_moves: false,
        approval_request: None,
    };
    let seams = Seams;
    let applied = apply_stored_package_policy_override(
        &evaluation(),
        &store,
        &artifact(),
        ARTIFACT_HASH,
        Path::new("/tmp/proj"),
        NOW,
        None,
        None,
        true,
        &seams,
        &seams,
        &seams,
        &seams,
    );
    let resolved = &applied.evaluation;
    assert!(store.claimed.borrow().is_empty());
    assert_eq!(resolved.policy_action().as_deref(), Some("review"));
    assert_eq!(resolved.value.get("saved_approval_applied"), None);
    assert_eq!(
        applied.lookup_error.as_deref(),
        Some("native_policy_decision_lookup_query_failed")
    );
    assert_eq!(
        store.events.borrow().as_slice(),
        [(
            "package_policy_lookup_failed".to_string(),
            json!({ "code": "native_policy_decision_lookup_query_failed" }),
            NOW.to_string(),
        )]
    );
}

#[test]
fn a_saved_row_recording_another_action_is_not_claimed_as_an_approval() {
    for action in ["block", "review", "require-reapproval"] {
        let (unchanged, claims) = resolve_with_claim(
            Some(json!({
                "decision_id": 7,
                "action": action,
                "artifact_hash": ARTIFACT_HASH,
            })),
            true,
        );
        // The lanes that own a block or a review row read it themselves; the
        // claim is never spent on one.
        assert!(claims.is_empty(), "{action}");
        assert_eq!(
            unchanged.policy_action().as_deref(),
            Some("review"),
            "{action}"
        );
        assert_eq!(
            unchanged.value.get("saved_approval_applied"),
            None,
            "{action}"
        );
    }
    // A row with no action at all is read the same way.
    let unchanged = resolve(Some(json!({
        "decision_id": 7,
        "artifact_hash": ARTIFACT_HASH,
    })));
    assert_eq!(unchanged.value.get("saved_approval_applied"), None);
}

#[test]
fn the_saved_row_is_looked_up_under_the_artifacts_harness_and_workspace_identity() {
    let row = json!({
        "decision_id": 7,
        "action": "allow",
        "artifact_hash": ARTIFACT_HASH,
    });
    let (_, _, lookups) = resolve_recording(Some(row), true);
    let (harness, artifact_id, artifact_hash, workspace) =
        lookups.first().expect("the store was asked for a lookup");
    assert_eq!(harness, "codex");
    assert_eq!(artifact_id, "codex:package-request:npm:left-pad");
    assert_eq!(artifact_hash.as_deref(), Some(ARTIFACT_HASH));
    // The lookup is scoped by the runtime workspace identity a package
    // approval is saved under, never by the workspace path.
    assert_ne!(workspace, "/tmp/proj");
    assert!(
        workspace.starts_with("package-request-workspace"),
        "{workspace}"
    );
}

fn install_intent() -> PackageIntent {
    PackageIntent {
        package_manager: "npm".to_string(),
        intent_kind: "install",
        command_tokens: vec![
            "npm".to_string(),
            "install".to_string(),
            "left-pad".to_string(),
        ],
        redacted_command: "npm install left-pad".to_string(),
        targets: vec![PackageIntentTarget {
            ecosystem: "npm".to_string(),
            package_name: Some("left-pad".to_string()),
            raw_spec: "left-pad".to_string(),
            requested_specifier: None,
            source_url: None,
            source_kind: None,
            source_repository: None,
            source_revision_kind: None,
            source_identity: None,
            source_invalid_reason: None,
            alias: None,
            dependency_group: None,
            extras: Vec::new(),
            editable: false,
        }],
        manifest_paths: Vec::new(),
        lockfile_paths: Vec::new(),
        flags: Vec::new(),
        notes: Vec::new(),
        local_executions: Vec::new(),
        execution_context_hashes: Vec::new(),
        execution_context_cwds: Vec::new(),
        execution_context_reason_codes: Vec::new(),
        routine_local_runner: false,
        launch_keeps_npm_environment: false,
    }
}

#[test]
fn a_failed_refresh_after_a_consumed_claim_keeps_the_review() {
    let home = std::env::temp_dir().join(format!(
        "hol-guard-refresh-lookup-{}-{}",
        std::process::id(),
        crate::unique_nanos::unique_nanos(),
    ));
    std::fs::create_dir_all(home.join("package-shims").join("bin")).unwrap();
    let workspace = home.join("proj");
    std::fs::create_dir_all(&workspace).unwrap();
    let built = build_package_request_artifact(
        LOCAL_SUPPLY_CHAIN_HARNESS,
        &install_intent(),
        "hol-guard.toml",
        "project",
    );
    let store = SavedApprovalStore {
        home: home.clone(),
        decision: Some(json!({
            "decision_id": 7,
            "action": "allow",
            "artifact_hash": ARTIFACT_HASH,
        })),
        claim_succeeds: true,
        claimed: RefCell::new(Vec::new()),
        looked_up: RefCell::new(Vec::new()),
        lookup_error: None,
        events: RefCell::new(Vec::new()),
        lookup_calls: RefCell::new(0),
        fail_lookup_after: Some(1),
        later_decision: None,
        refused_claims: RefCell::new(0),
        later_revision_moves: false,
        approval_request: None,
    };
    let initial = PackageProtectAuthority {
        intent: install_intent(),
        artifact: built,
        evaluation: evaluation(),
        current_action: Some(json!("review")),
        execution_context: PackageExecutionContext {
            digest: "d".repeat(64),
            portable: false,
            components: Vec::new(),
            non_portable_reason: None,
        },
        artifact_hash: ARTIFACT_HASH.to_string(),
        launch_identity: Value::Null,
        launch_cwd: workspace.clone(),
        launch_environment: BTreeMap::new(),
        additional_current_action: None,
        additional_policy_context: None,
        observe_mode: false,
        invoking_harness: LOCAL_SUPPLY_CHAIN_HARNESS.to_string(),
    };
    let seams = Seams;
    let bind = |_home: Option<&Path>| {};
    let (_authority, resolved) = final_package_protect_authority(
        initial,
        &evaluation(),
        true,
        &[
            "npm".to_string(),
            "install".to_string(),
            "left-pad".to_string(),
        ],
        &store,
        &workspace,
        NOW,
        None,
        None,
        None,
        &seams,
        &seams,
        &seams,
        &bind,
        &seams,
        &seams,
    )
    .expect("the refresh runs");
    assert_eq!(store.claimed.borrow().len(), 1);
    assert_eq!(*store.lookup_calls.borrow(), 2);
    assert_eq!(resolved.policy_action().as_deref(), Some("review"));
    assert_eq!(resolved.value.get("saved_approval_applied"), None);
    assert_eq!(
        resolved
            .value
            .get("package_policy_lookup_error")
            .and_then(Value::as_str),
        Some("native_policy_decision_lookup_query_failed")
    );
    let _ = std::fs::remove_dir_all(&home);
}

// Sibling approvals that move the authority revision before this request's
// claim.
#[path = "local_supply_chain_saved_claim_sibling_tests.rs"]
mod sibling;

// Blood's unresolved update requires a fresh consumed package claim.
#[path = "local_supply_chain_blood_claim_tests.rs"]
mod blood;
