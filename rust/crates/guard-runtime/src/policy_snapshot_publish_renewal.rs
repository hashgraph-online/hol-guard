//! Schedule publication renewal and retries.

use crate::hook_policy_admission_op::TRANSIENT_PUBLICATION_ERRORS;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;

pub(crate) const RETRY_TIMING_FEATURE: &str = "native-policy-snapshot-retry-timing-v1";
pub(crate) const RESIDENT_RECOVERY_FEATURE: &str = "native-policy-snapshot-resident-recovery-v1";
pub(crate) const RETRY_COMMAND: &str = "policy-snapshot-publication-retry";
pub(crate) const RETRY_COMMAND_FEATURE: &str = "native-policy-snapshot-publication-retry-v1";
pub(crate) const RENEWAL_COMMAND: &str = "policy-snapshot-publication-renewal";
pub(crate) const RENEWAL_COMMAND_FEATURE: &str = "native-policy-snapshot-publication-renewal-v1";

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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetryRequest {
    error: String,
    retry: RetryTiming,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewalRequest {
    expires_at_ms: u64,
    observed_at_ms: u64,
    generation: u64,
    policy_digest: String,
}

/// Plan a worker failure that occurred outside the native publish exchange.
pub(crate) fn plan_retry(input: impl Read) -> Result<Value, String> {
    const INVALID: &str = "native_policy_snapshot_retry_invalid";
    let request: RetryRequest = read_request(input, INVALID)?;
    let receipt = failure_response(request.error, Some(request.retry));
    if receipt.get("retry_timing").is_none() {
        return Err(INVALID.into());
    }
    Ok(receipt)
}

/// Issue the same renewal receipt for an earlier runtime's acknowledged snapshot.
pub(crate) fn plan_renewal(input: impl Read) -> Result<Value, String> {
    const INVALID: &str = "native_policy_snapshot_renewal_invalid";
    let request: RenewalRequest = read_request(input, INVALID)?;
    if request.generation == 0 || !super::valid_digest(&request.policy_digest) {
        return Err(INVALID.into());
    }
    Ok(json!({
        "renewal_due_at_ms": due_ms(
            request.expires_at_ms,
            request.observed_at_ms,
            request.generation,
            &request.policy_digest,
        )
    }))
}

fn read_request<T: serde::de::DeserializeOwned>(
    input: impl Read,
    invalid: &'static str,
) -> Result<T, String> {
    const MAX_REQUEST_BYTES: usize = 1_024;
    let mut bytes = Vec::new();
    input
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| crate::hardening::read_error(&error, invalid))?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(invalid.into());
    }
    serde_json::from_slice(&bytes).map_err(|_| invalid.to_owned())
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
    fn standalone_renewal_returns_the_same_time_as_publish() {
        let digest = "a".repeat(64);
        let request = json!({
            "generation": 4,
            "policy_digest": digest,
            "observed_at_ms": 1_000,
            "expires_at_ms": 86_401_000,
        });
        let encoded = serde_json::to_vec(&request).unwrap();
        let receipt = plan_renewal(encoded.as_slice()).unwrap();
        assert_eq!(
            receipt["renewal_due_at_ms"],
            json!(due_ms(86_401_000, 1_000, 4, &digest))
        );
    }

    #[test]
    fn standalone_retry_returns_the_same_receipt_as_publish() {
        let request = json!({
            "error": "native_client_timed_out",
            "retry": {"failure_count": 3, "poll_seconds": 0.25, "resident_recovery": [2, 0]},
        });
        let encoded = serde_json::to_vec(&request).unwrap();
        let actual = plan_retry(encoded.as_slice()).unwrap();
        let expected = failure_response(
            "native_client_timed_out".into(),
            Some(RetryTiming {
                failure_count: 3,
                poll_seconds: 0.25,
                resident_recovery: Some([2, 0]),
            }),
        );
        assert_eq!(actual, expected);
        assert_eq!(actual["resident_recovery"], json!([2, 0, 3, 30]));

        for invalid in [
            serde_json::to_vec(&json!({"error": "bad code", "retry": request["retry"]})).unwrap(),
            vec![b' '; 1_025],
        ] {
            assert_eq!(
                plan_retry(invalid.as_slice()).unwrap_err(),
                "native_policy_snapshot_retry_invalid"
            );
        }
    }

    #[test]
    fn retry_caps_transient_changes_but_backs_off_when_the_runtime_is_unavailable() {
        let delay = |error, failure_count| {
            let timing = RetryTiming {
                failure_count,
                poll_seconds: 0.25,
                resident_recovery: None,
            }
            .delay(error)
            .unwrap();
            (timing[1].as_f64().unwrap(), timing[2].as_f64().unwrap())
        };
        for code in [
            "native_policy_snapshot_resident_changed",
            "native_command_control_binding_changed",
            "native_command_pack_projection_changed",
            "native_business_source_binding_changed",
            "native_local_cli_revision_changed",
            "native_provider_catalog_changed",
        ] {
            for failure_count in 1..=8 {
                let (backoff, jitter) = delay(code, failure_count);
                assert!(backoff + jitter <= 0.6, "{code}");
            }
        }
        let code = "native_policy_snapshot_runtime_unavailable";
        assert_eq!(delay(code, 1).0, 0.25);
        assert_eq!(delay(code, 2).0, 0.5);
        assert!(delay(code, 8).0 >= 4.0);
    }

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
