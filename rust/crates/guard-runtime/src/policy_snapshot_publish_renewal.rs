//! Schedule publication renewal and retries.

use crate::hook_policy_admission_op::TRANSIENT_PUBLICATION_ERRORS;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) const RETRY_TIMING_FEATURE: &str = "native-policy-snapshot-retry-timing-v1";
pub(crate) const RESIDENT_RECOVERY_FEATURE: &str = "native-policy-snapshot-resident-recovery-v1";

const RESIDENT_REVIVE_FAILURE_STREAK: u64 = 3;
const RESIDENT_REVIVE_MAX_ATTEMPTS: u64 = 3;
const RESIDENT_REVIVE_COOLDOWN_SECONDS: u64 = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetryTiming {
    failure_count: u64,
    poll_seconds: f64,
    resident_recovery: Option<[u64; 2]>,
}

pub(super) fn failure_response(code: String, retry: Option<RetryTiming>) -> Value {
    let mut response = json!({"error": code});
    let Some(retry) = retry else { return response };
    if let Some(timing) = retry.delay(&code) {
        response["retry_timing"] = timing;
        if let Some(state) = retry
            .resident_recovery
            .and_then(|state| resident_recovery(&code, state))
        {
            response["resident_recovery"] = state;
        }
    }
    response
}

fn resident_recovery(code: &str, [streak, attempts]: [u64; 2]) -> Option<Value> {
    let resident_failure = code.starts_with("native_client_")
        || code.starts_with("native_frame_")
        || code.starts_with("native_resident_")
        || guard_contracts::NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES.contains(&code);
    let next_streak = if resident_failure {
        streak.checked_add(1)?
    } else {
        0
    };
    let cooldown = (next_streak >= RESIDENT_REVIVE_FAILURE_STREAK
        && attempts < RESIDENT_REVIVE_MAX_ATTEMPTS)
        .then_some(RESIDENT_REVIVE_COOLDOWN_SECONDS);
    Some(json!([streak, attempts, next_streak, cooldown]))
}

impl RetryTiming {
    fn delay(&self, code: &str) -> Option<Value> {
        if self.failure_count == 0
            || !self.poll_seconds.is_finite()
            || self.poll_seconds <= 0.0
            || code.is_empty()
            || code.len() > 128
            || !code.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-=,:?".contains(&byte)
            })
        {
            return None;
        }
        let cap = if TRANSIENT_PUBLICATION_ERRORS.contains(&code) {
            0.5
        } else {
            5.0
        };
        let delay =
            (self.poll_seconds * f64::from(1_u32 << (self.failure_count - 1).min(5))).min(cap);
        let seed = Sha256::digest(format!("{}:{code}", self.failure_count).as_bytes());
        let fraction = f64::from(u16::from_be_bytes([seed[0], seed[1]])) / 65536.0;
        let jitter = (self.poll_seconds * 0.25).min(0.1) * fraction;
        Some(json!([self.failure_count, delay, jitter]))
    }
}

pub(super) fn due_ms(expires: u64, now: u64, generation: u64, digest: &str) -> u64 {
    let remaining = expires.saturating_sub(now) as f64;
    let lead = (remaining * 0.1).clamp(1_000.0, 300_000.0);
    let seed = Sha256::digest(format!("{generation}:{digest}").as_bytes());
    let fraction = f64::from(u32::from_be_bytes([seed[0], seed[1], seed[2], seed[3]]))
        / (f64::from(u32::MAX) + 1.0);
    let jitter = (remaining * 0.05).min(30_000.0) * fraction;
    now.min(expires)
        .saturating_add((remaining - lead - jitter).max(0.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_receipt_counts_transport_failures_and_limits_revivals() {
        for (code, state, expected) in [
            ("native_client_timed_out", [1, 0], json!([1, 0, 2, null])),
            ("native_client_timed_out", [2, 0], json!([2, 0, 3, 30])),
            (
                "native_resident_restart_circuit_open",
                [4, 3],
                json!([4, 3, 5, null]),
            ),
            (
                "native_policy_snapshot_ack_mismatch",
                [4, 2],
                json!([4, 2, 0, null]),
            ),
        ] {
            let retry = RetryTiming {
                failure_count: 1,
                poll_seconds: 0.25,
                resident_recovery: Some(state),
            };
            assert_eq!(
                failure_response(code.to_owned(), Some(retry))["resident_recovery"],
                expected
            );
        }
    }
}
