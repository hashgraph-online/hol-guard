#![forbid(unsafe_code)]

use super::write_delivery_uncertain;
use crate::resident_client::ResidentClientError;
use serde_json::json;

#[test]
fn possible_delivery_of_workspace_verification_is_never_replayed() {
    let frame = |method: &str| {
        serde_json::to_vec(&json!({
            "operation": "guard_store", "request": {"method": method},
        }))
        .expect("test frame")
    };
    let before = ResidentClientError {
        code: "native_client_auth_nonce_failed".to_owned(),
        retryable_teardown: true,
        request_may_have_arrived: false,
    };
    let lost = ResidentClientError {
        code: "native_client_response_read_failed".to_owned(),
        retryable_teardown: false,
        request_may_have_arrived: true,
    };
    assert!(!write_delivery_uncertain(
        &frame("verify_workspace_fix_proposals"),
        &before
    ));
    assert!(write_delivery_uncertain(
        &frame("verify_workspace_fix_proposals"),
        &lost
    ));
    assert!(write_delivery_uncertain(
        &frame("prepare_codex_live_decision"),
        &lost
    ));
    assert!(!write_delivery_uncertain(
        &frame("record_headless_receipt"),
        &before
    ));
    assert!(write_delivery_uncertain(
        &frame("record_headless_receipt"),
        &lost
    ));
    let legacy_headless = serde_json::to_vec(&json!({
        "operation": "guard_store",
        "request": {"method": "add_receipt", "args": {"receipt": {"approval_source": "guard-cloud-headless"}}},
    })).expect("test frame");
    assert!(!write_delivery_uncertain(&legacy_headless, &before));
    assert!(write_delivery_uncertain(&legacy_headless, &lost));
    assert!(!write_delivery_uncertain(
        &frame("record_consumer_artifact_persistence"),
        &before
    ));
    assert!(write_delivery_uncertain(
        &frame("record_consumer_artifact_persistence"),
        &lost
    ));
    // Unrelated existing receipt calls retain their published delivery contract.
    assert!(!write_delivery_uncertain(&frame("add_receipt"), &lost));
    // The explicit read-only preflight has no new write semantics.
    assert!(!write_delivery_uncertain(
        &frame("workspace_fix_verification_pending"),
        &lost
    ));
    assert!(!write_delivery_uncertain(&frame("unknown_method"), &lost));
}
