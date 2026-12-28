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
    // The explicit read-only preflight has no new write semantics.
    assert!(!write_delivery_uncertain(
        &frame("workspace_fix_verification_pending"),
        &lost
    ));
    assert!(!write_delivery_uncertain(&frame("unknown_method"), &lost));
}
