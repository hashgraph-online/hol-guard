//! Configured workspace policy is required even before an update resolves targets.
use super::*;
use crate::package_authority_op::{ResidentEvalDeps, ResidentSupplyChainStore};
use guard_command::supply_chain_package_eval::evaluate_package_request_artifact;

#[test]
fn unresolved_blood_update_holds_until_configured_workspace_policy_is_valid() {
    let (home, connection) = home("anonymous-blood-workspace-policy");
    let db = home.join("guard.db");
    let holder = ResidentEvalDeps::new(&db, &home);
    let store = ResidentSupplyChainStore::new(&db, &home);
    let _offline = crate::supply_chain_egress::deny_egress().unwrap();
    let intent = parse_package_intent("blood pkg update", None, None, None, None).unwrap();
    assert!(intent.targets.is_empty());
    let artifact = build_package_request_artifact("guard-cli", &intent, "project.json", "project");
    let evaluate = || {
        evaluate_package_request_artifact(
            &artifact,
            &store,
            &holder.as_deps(),
            Some(&home),
            None,
            false,
            false,
        )
        .unwrap()
    };
    let before = evaluate();
    assert_eq!(before.decision, "ask");
    sync_state(
        &connection,
        "oauth_local_credentials",
        r#"{"workspace_id":"synthetic-workspace"}"#,
    );
    let held = evaluate();
    assert_eq!(held.decision, "block");
    assert!(held
        .reasons
        .iter()
        .any(|r| r["code"] == "blood_policy_unavailable"));
    assert!(held
        .reasons
        .iter()
        .any(|r| r["code"] == "blood_update_resolution"));
}
