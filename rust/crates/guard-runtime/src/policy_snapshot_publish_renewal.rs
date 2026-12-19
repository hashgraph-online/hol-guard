//! Schedule publication renewal and retries.

use crate::hook_policy_admission_op::TRANSIENT_PUBLICATION_ERRORS;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) const RETRY_TIMING_FEATURE: &str = "native-policy-snapshot-retry-timing-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetryTiming {
    failure_count: u64,
    poll_seconds: f64,
}

pub(super) fn failure_response(code: String, retry: Option<RetryTiming>) -> Value {
    let timing = retry.and_then(|retry| retry.delay(&code));
    let mut response = json!({"error": code});
    if let Some(timing) = timing {
        response["retry_timing"] = timing;
    }
    response
}

impl RetryTiming {
    fn delay(self, code: &str) -> Option<Value> {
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
