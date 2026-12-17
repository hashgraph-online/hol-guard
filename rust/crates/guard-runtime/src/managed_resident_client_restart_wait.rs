//! Retry a hook adapter request once when the scoped restart circuit will
//! reopen soon enough to leave time for its answer.

use std::path::Path;
use std::time::{Duration, Instant};

use super::super::{client_timeout_policy::hook_adapter_time_left, restart_budget};
use crate::resident_state::{runtime_digest, state_scope};

const MIN_RESPONSE_BUDGET: Duration = Duration::from_secs(1);

pub(super) fn wait_if_budgeted(
    state_base: &Path,
    payload: &[u8],
    deadline: Instant,
) -> Option<Instant> {
    let envelope = crate::strict_json_value(payload).ok()?;
    let measured_at = Instant::now();
    let remaining = hook_adapter_time_left(&envelope)?;
    let deadline = deadline.min(measured_at.checked_add(remaining)?);
    if deadline.saturating_duration_since(Instant::now()) < MIN_RESPONSE_BUDGET {
        return None;
    }
    let scope = state_scope(state_base, &runtime_digest().ok()?).ok()?;
    let delay = restart_budget::circuit_delay(&scope, deadline).ok()?;
    if deadline.saturating_duration_since(Instant::now())
        < delay.saturating_add(MIN_RESPONSE_BUDGET)
    {
        return None;
    }
    // The first attempt has released its startup, update and budget locks.
    // Rediscover under the normal locks after the wait, so another client
    // may recover the resident in the meantime.
    std::thread::sleep(delay);
    Some(deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn hook_wait_leaves_restart_charges_to_the_next_authenticated_attempt() {
        let home = tempfile::tempdir().unwrap();
        let base = home.path().canonicalize().unwrap();
        let scope = state_scope(&base, &runtime_digest().unwrap()).unwrap();
        for _ in 0..3 {
            restart_budget::consume(&scope).unwrap();
        }
        assert_eq!(
            restart_budget::consume(&scope).unwrap_err(),
            restart_budget::CIRCUIT_OPEN
        );
        let circuit = scope.join("restart-budget.json");
        let before = std::fs::read(&circuit).unwrap();
        let wall_deadline =
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + Duration::from_secs(5);
        let request = serde_json::to_vec(&serde_json::json!({
            "operation": "hook_adapter",
            "deadline_at_unix_micros": u64::try_from(wall_deadline.as_micros()).unwrap(),
        }))
        .unwrap();
        let short = Instant::now() + Duration::from_millis(500);
        assert!(wait_if_budgeted(&base, &request, short).is_none());
        let generous = Instant::now() + Duration::from_secs(5);
        assert!(wait_if_budgeted(&base, br#"{"operation":"hook_adapter"}"#, generous).is_none());
        let deadline = wait_if_budgeted(&base, &request, generous).unwrap();
        assert!(deadline <= generous);
        assert_eq!(
            restart_budget::circuit_delay(&scope, deadline).unwrap(),
            Duration::ZERO,
        );
        assert_eq!(std::fs::read(&circuit).unwrap(), before);
        restart_budget::consume(&scope).unwrap();
    }
}
