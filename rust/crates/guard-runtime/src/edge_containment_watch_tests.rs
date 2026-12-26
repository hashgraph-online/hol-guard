//! Contained entry in Watch: the call is recorded and runs as issued.

use serde_json::json;

use super::rewrite;
use super::tests::{envelope, no_native};

#[test]
fn a_watched_call_contained_entry_admitted_is_not_moved_into_the_box() {
    let workspace = tempfile::tempdir().expect("workspace");
    let admitted = json!({
        "decision": "deny",
        "minimum_action": "sandbox-required",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "reason": guard_command::contained_entry::UNFINISHED_ENTRY_REASON,
    });
    for harness in ["claude-code", "codex"] {
        let mut watched = envelope(workspace.path(), true);
        watched.harness = harness.to_owned();
        watched.recording_only = true;
        let recorded = json!({"decision": "allow", "observe_mode": true});
        let mut response = Some(recorded.clone());

        let answer = rewrite(
            &watched,
            harness,
            "sink",
            &admitted,
            false,
            &mut response,
            no_native,
        );

        assert_eq!(answer, None, "{harness}");
        assert_eq!(response, Some(recorded), "{harness}");
    }
}
