use serde_json::{json, Map, Value};

use super::*;
use guard_command::contained_expectation::evidence_changed;

fn receipt(reason: &str, digest: &str) -> Map<String, Value> {
    let Value::Object(map) = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason": reason,
        "command_binding_digest": digest,
    }) else {
        unreachable!()
    };
    map
}

const LATE: &str = guard_command::contained_entry::UNFINISHED_ENTRY_REASON;

#[test]
fn a_launch_needs_a_check_that_finished() {
    assert!(finished(&receipt("contained", "sha256:a")).is_ok());
    let failure = finished(&receipt(LATE, "sha256:a")).unwrap_err();
    assert_eq!(failure.reason, super::super::INVALID_COMMAND);
    assert!(failure.message.contains("did not run"));
    assert!(!failure.message.contains("http"));
}

#[test]
fn a_finished_first_receipt_pins_its_evidence() {
    let first = receipt("contained", "sha256:a");
    assert!(!evidence_changed(&first, &receipt("contained", "sha256:a")));
    assert!(evidence_changed(&first, &receipt("contained", "sha256:b")));
}

/// The first check ran out of time, so its digest covers partial evidence.
/// The finished second check is the one that binds the launch.
#[test]
fn a_first_receipt_that_ran_out_of_time_is_bound_by_the_finished_second() {
    let first = receipt(LATE, "sha256:partial");
    assert!(!evidence_changed(
        &first,
        &receipt("contained", "sha256:full")
    ));
}
