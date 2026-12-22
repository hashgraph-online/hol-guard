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
    assert!(Instant::now() >= deadline);
    assert!(!result.observed_workspace_policy);
    assert_eq!(
        result.reply["fail_safe"]["reason_code"],
        "native_policy_not_ready"
    );
}
