//! A publisher that could not take the generation lock in time.

use super::*;
use serde_json::json;

const LOCK_TIMEOUT: &str = "native_policy_snapshot_generation_lock_timeout";

fn observation(acknowledged: bool, error: Option<&str>) -> Map<String, Value> {
    json!({
        "workspace_preparation": {
            "acknowledged": acknowledged,
            "covered_by_ack": false,
            "overlay_pending": !acknowledged,
        },
        "workspace_convergence": {
            "closed": false,
            "can_wait": true,
            "can_nudge": true,
            "last_error": error,
            "resident_failure_streak": 0,
            "remaining_ms": 1_500,
        },
    })
    .as_object()
    .unwrap()
    .clone()
}

#[test]
fn a_hook_waits_for_a_held_generation_lock_and_then_proceeds() {
    let mut replies = [
        observation(false, Some(LOCK_TIMEOUT)),
        observation(false, Some(LOCK_TIMEOUT)),
        observation(true, None),
    ]
    .into_iter();
    let result = prepare_hook(Instant::now() + Duration::from_secs(3), |_, _, _| {
        replies.next()
    })
    .expect("an answered preparation");
    assert!(result.observed_workspace_policy);
    assert!(result.reply.is_empty());
    assert!(replies.next().is_none());
}

#[test]
fn a_generation_lock_that_is_never_released_stops_the_call() {
    let deadline = Instant::now() + Duration::from_millis(300);
    let result = prepare_hook(deadline, |_, _, _| {
        std::thread::sleep(Duration::from_millis(20));
        Some(observation(false, Some(LOCK_TIMEOUT)))
    })
    .expect("an answered preparation");
    // Refusal is timely only once no whole publication wait fits.
    assert!(
        deadline.saturating_duration_since(Instant::now())
            < hook_workspace_convergence::MIN_PUBLICATION_WAIT
    );
    assert!(!result.observed_workspace_policy);
    assert_eq!(
        result.reply["fail_safe"]["reason_code"],
        "native_policy_not_ready"
    );
}

#[test]
fn a_refusal_keeps_the_publishers_error_apart_from_no_answer() {
    let soon = || Instant::now() + Duration::from_secs(3);
    let error = "native_command_program_binding_mismatch";
    let mut refused = json!({
        "workspace_preparation": {
            "acknowledged": false,
            "covered_by_ack": false,
            "overlay_pending": true,
        },
        "workspace_convergence": {
            "closed": false,
            "can_wait": true,
            "can_nudge": true,
            "last_error": error,
            "resident_failure_streak": 4,
            "remaining_ms": 3000,
        },
    });
    assert_eq!(
        converge(soon(), |_, _, _| refused.as_object().cloned()),
        Err(Unready::Refused(Some(error.to_owned()), None))
    );
    // How long the publisher has been failing reaches the watch, not the host.
    refused["policy_failing_ms"] = json!(90_000);
    let failing = Some(Duration::from_secs(90));
    assert_eq!(
        converge(soon(), |_, _, _| refused.as_object().cloned()),
        Err(Unready::Refused(Some(error.to_owned()), failing))
    );
    let hook = prepare_hook(soon(), |_, _, _| refused.as_object().cloned()).unwrap();
    assert_eq!(hook.failing, failing);
    assert!(!json!(hook.reply).to_string().contains("policy_failing_ms"));
    assert_eq!(converge(soon(), |_, _, _| None), Err(Unready::Unanswered));
}
