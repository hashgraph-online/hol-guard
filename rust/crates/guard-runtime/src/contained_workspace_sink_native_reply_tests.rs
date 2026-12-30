use serde_json::json;

use super::*;

fn failure(reason: &str) -> Failure {
    envelope(json!({"reason_code": reason, "message": "synthetic refusal"})).unwrap_err()
}

/// The workspace profile's search of its roots refuses a box by these names.
/// They reach the user as that refusal, not as an invalid reply.
#[test]
fn a_link_check_refusal_keeps_its_reason() {
    for reason in [
        "workspace_contained_protected_file_linked",
        "workspace_contained_link_check_budget",
        "workspace_contained_link_check_slow",
        "workspace_contained_multi_link_budget",
        "workspace_contained_credential_names_budget",
    ] {
        let failure = failure(reason);
        assert_eq!(failure.reason, reason);
        assert_eq!(failure.message, "synthetic refusal");
    }
}

/// A refusal in the planner's own words reaches the agent as what happened and
/// what to do. The planner still says exactly those words.
#[test]
fn a_refusal_that_says_nothing_useful_is_reworded() {
    let planner = [
        include_str!("../../guard-command/src/contained_argv.rs"),
        include_str!("../../guard-command/src/restricted_pytest/workspace.rs"),
    ];
    for (unclear, clear) in UNCLEAR {
        assert!(planner.iter().any(|source| source.contains(unclear)));
        let reply = json!({"reason_code": INVALID_COMMAND, "message": unclear});
        let failure = envelope(reply).unwrap_err();
        assert_eq!(failure.reason, INVALID_COMMAND);
        assert_eq!(failure.message, clear);
        assert!(clear.contains(". Run "));
        // A step before the sandbox may already have run on the host.
        assert!(!clear.contains("nothing ran"));
    }
}
