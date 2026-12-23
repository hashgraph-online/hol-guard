//! Bounded orphan-worker retirement request, owned by native daemon management.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{host, Caller, Deadline};

const ORPHAN_REAP_TIMEOUT: Duration = Duration::from_secs(15);
const ORPHAN_REAP_LAUNCH_RESERVE: Duration = Duration::from_millis(250);
const ORPHAN_REAP_MAX_BUDGET_MS: u128 = 60_000;

fn request(own_pid: i64, remaining: Duration) -> Option<Value> {
    let budget = remaining.saturating_sub(ORPHAN_REAP_LAUNCH_RESERVE);
    if budget.is_zero() {
        return None;
    }
    Some(json!({
        "schema": "orphaned-worker-reap.v1",
        "self_pid": own_pid,
        "budget_ms": budget.as_millis().min(ORPHAN_REAP_MAX_BUDGET_MS),
    }))
}

pub(in crate::daemon_manage) fn reap_orphaned_workers(caller: &Caller, deadline: Deadline) {
    if host::nt() {
        return;
    }
    let deadline = deadline
        .0
        .unwrap_or_else(|| Instant::now() + ORPHAN_REAP_TIMEOUT);
    let Some(request) = request(
        caller.own_pid,
        deadline.saturating_duration_since(Instant::now()),
    ) else {
        return;
    };
    let text = request.to_string();
    let _ = crate::orphaned_worker_reap::run_command(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_remaining_budget_include_the_reserve() {
        for (remaining, expected) in [
            (ORPHAN_REAP_TIMEOUT, 14_750),
            (Duration::from_secs(2), 1_750),
            (Duration::from_millis(500), 250),
            (Duration::from_secs(120), 60_000),
        ] {
            assert_eq!(
                request(23, remaining),
                Some(json!({
                    "schema": "orphaned-worker-reap.v1",
                    "self_pid": 23,
                    "budget_ms": expected,
                }))
            );
        }
    }

    #[test]
    fn no_request_when_budget_cannot_cover_reserve() {
        for remaining in [
            Duration::ZERO,
            Duration::from_millis(1),
            ORPHAN_REAP_LAUNCH_RESERVE,
        ] {
            assert_eq!(request(23, remaining), None);
        }
    }
}
