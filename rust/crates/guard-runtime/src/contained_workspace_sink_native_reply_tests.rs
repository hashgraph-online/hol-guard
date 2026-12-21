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
        "workspace_contained_multi_link_budget",
        "workspace_contained_credential_names_budget",
    ] {
        let failure = failure(reason);
        assert_eq!(failure.reason, reason);
        assert_eq!(failure.message, "synthetic refusal");
    }
}
