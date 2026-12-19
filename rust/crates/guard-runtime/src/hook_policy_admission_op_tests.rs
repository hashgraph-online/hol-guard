use super::{evaluate, HookPolicyAdmissionRequestV1};
use serde_json::Value;

fn request(last_error: Option<&str>, streak: u64) -> HookPolicyAdmissionRequestV1 {
    HookPolicyAdmissionRequestV1 {
        schema: "guard-hook-policy-admission-request.v1".to_owned(),
        request_id: "request-1".to_owned(),
        last_error: last_error.map(str::to_owned),
        resident_failure_streak: Some(streak),
        direct_workspace_step: None,
    }
}

fn reason(last_error: Option<&str>, streak: u64) -> String {
    let value: Value = serde_json::from_slice(&evaluate(&request(last_error, streak)).unwrap())
        .expect("valid admission response");
    value["result"]["reason"]
        .as_str()
        .expect("reason")
        .to_owned()
}

fn waits_for_ack(last_error: Option<&str>, streak: u64) -> bool {
    let value: Value = serde_json::from_slice(&evaluate(&request(last_error, streak)).unwrap())
        .expect("valid admission response");
    value["result"]["wait_for_ack"]
        .as_bool()
        .expect("wait_for_ack")
}

#[test]
fn no_error_uses_retry_advice() {
    assert_eq!(
        reason(None, 0),
        "HOL Guard could not prepare the native policy safely. This is usually temporary. Retry this action."
    );
}

#[test]
fn persistent_install_error_requires_repair() {
    assert!(reason(Some("native_command_program_binding_mismatch"), 1).contains("hol-guard doctor"));
}

#[test]
fn repeated_resident_failures_require_repair() {
    let value = reason(Some("native_client_timed_out"), 4);
    assert!(value.contains("Retry once more"));
    assert!(value.contains("hol-guard repair"));
}

#[test]
fn policy_source_fence_has_fixed_retry_window() {
    assert_eq!(
        reason(Some("native_business_source_mutation_in_progress"), 4),
        "Guard is finishing a policy update; this action was not run. Retry after 8 seconds."
    );
}

#[test]
fn transient_publication_errors_wait_for_a_fresh_ack() {
    assert!(waits_for_ack(
        Some("native_policy_snapshot_resident_changed"),
        0
    ));
    assert!(waits_for_ack(Some("native_policy_snapshot_expired"), 0));
    assert!(waits_for_ack(Some("native_client_timed_out"), 3));
}

#[test]
fn unrecoverable_or_repeated_resident_errors_fail_fast() {
    assert!(!waits_for_ack(
        Some("native_policy_snapshot_ack_mismatch"),
        0
    ));
    assert!(!waits_for_ack(
        Some("native_command_program_binding_mismatch"),
        0
    ));
    assert!(!waits_for_ack(Some("native_client_timed_out"), 4));
}

#[test]
fn malformed_state_is_rejected() {
    let mut request = request(Some("bad\ncode"), 0);
    assert_eq!(
        evaluate(&request).unwrap_err(),
        "hook_policy_admission_payload_invalid"
    );
    request.last_error = Some("ok".repeat(129));
    assert_eq!(
        evaluate(&request).unwrap_err(),
        "hook_policy_admission_payload_invalid"
    );
}

#[test]
fn standalone_cli_matches_the_resident_posture() {
    let response = super::cli(
        br#"{"schema":"guard-hook-policy-admission-request.v1","request_id":"request-1","last_error":"native_client_timed_out","resident_failure_streak":4}"#,
    )
    .expect("valid standalone response");
    assert_eq!(response["result"]["request_id"], "request-1");
    assert_eq!(response["result"]["wait_for_ack"], false);
    assert!(response["result"]["reason"]
        .as_str()
        .expect("reason")
        .contains("hol-guard repair"));
}

#[test]
fn direct_workspace_wait_retries_and_stops_on_a_current_ack() {
    let mut wire = serde_json::json!({
        "schema": "guard-hook-policy-admission-request.v1",
        "request_id": "request-1",
        "direct_workspace_step": {
            "workspace_preparation": {
                "acknowledged": true, "covered_by_ack": false, "overlay_pending": true
            },
            "workspace_convergence": {
                "closed": false, "can_wait": true, "can_nudge": true, "last_error": null,
                "resident_failure_streak": 0, "remaining_ms": 400
            },
            "remaining_ms": 1000,
            "after_begin": true
        }
    });
    let evaluate_step = |wire: &Value| {
        let response = super::cli(&serde_json::to_vec(wire).unwrap()).unwrap();
        assert_eq!(response["result"]["request_id"], "request-1");
        response["result"]["workspace_step"].clone()
    };
    assert_eq!(
        evaluate_step(&wire),
        serde_json::json!({"action": "wait", "wait_ms": 400})
    );
    wire["direct_workspace_step"]["after_begin"] = false.into();
    assert_eq!(
        evaluate_step(&wire),
        serde_json::json!({"action": "retry", "wait_ms": 400})
    );
    wire["direct_workspace_step"]["workspace_convergence"]["can_nudge"] = false.into();
    assert_eq!(
        evaluate_step(&wire),
        serde_json::json!({"action": "refuse"})
    );
    wire["direct_workspace_step"]["workspace_convergence"]["can_nudge"] = true.into();
    wire["direct_workspace_step"]["remaining_ms"] = 0.into();
    assert_eq!(
        evaluate_step(&wire),
        serde_json::json!({"action": "refuse"})
    );
    wire["direct_workspace_step"]["workspace_preparation"]["overlay_pending"] = false.into();
    assert_eq!(evaluate_step(&wire), serde_json::json!({"action": "ready"}));
}

#[test]
fn worker_and_daemon_share_admission_for_every_retryable_error() {
    for code in super::TRANSIENT_PUBLICATION_ERRORS {
        assert!(waits_for_ack(Some(code), 0), "{code}");
        assert!(super::waits_for_ack(Some(code), 0), "{code}");
    }
    for missing in [None, Some(""), Some("   ")] {
        assert!(waits_for_ack(missing, 0));
        assert_eq!(reason(missing, 0), reason(None, 0));
    }
    assert!(!waits_for_ack(Some(" native_approval_authority_busy"), 0));
    assert!(!waits_for_ack(Some("unexpected_failure"), 0));
}
