//! Prove and maintain command evidence after a write failure, once failures
//! have stopped long enough for a runtime status read to attempt recovery.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use super::reads::{NativeReads, ReadConfig, HEALTH_STORE_BUSY_MS};
use crate::guard_store_cmd_maintenance::activity_args;
use crate::policy_bundle_time::{from_isoformat, micros_to_utc_isoformat};

const CHECK_INTERVAL: Duration = Duration::from_secs(5);
const RETRY_INTERVAL: Duration = Duration::from_secs(60);
const QUIET_INTERVAL: Duration = Duration::from_secs(600);
const REPAIR_ACTIVITY_BATCH_SIZE: i64 = 1_000;

#[derive(Default)]
pub(super) struct RepairSchedule {
    last_check: Option<Instant>,
    next_attempt: Option<Instant>,
}

impl RepairSchedule {
    fn should_check(&mut self, now: Instant) -> bool {
        if self
            .last_check
            .is_some_and(|last| now.saturating_duration_since(last) < CHECK_INTERVAL)
        {
            return false;
        }
        self.last_check = Some(now);
        self.next_attempt.is_none_or(|next| now >= next)
    }

    fn should_repair(&mut self, started: Instant, delay: Result<Option<Duration>, ()>) -> bool {
        match delay {
            Ok(None) => false,
            Ok(Some(delay)) if !delay.is_zero() => {
                self.next_attempt = started.checked_add(delay);
                false
            }
            result => {
                self.next_attempt = started.checked_add(RETRY_INTERVAL);
                result.is_ok()
            }
        }
    }
}

fn now_micros() -> Option<i64> {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_micros(),
    )
    .ok()
}

pub(super) fn persistence_health(
    config: &ReadConfig,
    reads: &NativeReads,
    busy_ms: u64,
) -> Option<Value> {
    reads.store_read_within(
        config,
        "get_command_activity_persistence_health",
        json!({}),
        busy_ms,
    )
}

/// Prove the real write path, roll back the probe row, and run one bounded batch.
pub(super) fn repair(config: &ReadConfig, reads: &NativeReads) -> Option<()> {
    let (retain_days, _, _) =
        crate::guard_config_load::evidence_retention(config.guard_home()).ok()?;
    let occurred_at = micros_to_utc_isoformat(now_micros()?, "+00:00")?;
    reads
        .store_write(
            config,
            "probe_command_activity_repair",
            json!({"occurred_at": occurred_at}),
        )
        .ok()?;
    let now = now_micros()?;
    let args = activity_args(now, retain_days, REPAIR_ACTIVITY_BATCH_SIZE)?;
    if reads
        .store_write(config, "maintain_command_activity", args)
        .is_err()
    {
        let occurred_at = micros_to_utc_isoformat(now, "+00:00")?;
        let _ = reads.store_write(
            config,
            "record_command_activity_persistence_failure",
            json!({"error_code": "maintenance_failed", "occurred_at": occurred_at}),
        );
        return None;
    }
    Some(())
}

/// A healthy store needs no repair. Treat a missing or unreadable answer as
/// a retry later, and allow old rows whose timestamp has no explicit offset.
fn repair_delay(health: &Value, now: i64) -> Result<Option<Duration>, ()> {
    if health
        .get("active_error_count")
        .and_then(Value::as_u64)
        .ok_or(())?
        == 0
    {
        return Ok(None);
    }
    let Some(last_error) = health.get("last_error_at").filter(|value| !value.is_null()) else {
        return Ok(Some(Duration::ZERO));
    };
    let failed_at = from_isoformat(last_error.as_str().ok_or(())?)
        .and_then(|parsed| parsed.utc_micros())
        .ok_or(())?;
    let age =
        Duration::from_micros(u64::try_from(now.saturating_sub(failed_at)).unwrap_or_default());
    Ok(Some(QUIET_INTERVAL.saturating_sub(age)))
}

/// Skip concurrent dashboard requests while one is checking or repairing.
pub(super) fn repair_if_degraded(config: &ReadConfig, reads: &NativeReads) {
    let Ok(mut schedule) = reads.activity_repair_schedule.try_lock() else {
        return;
    };
    let started = Instant::now();
    if !schedule.should_check(started) {
        return;
    }
    let delay = persistence_health(config, reads, HEALTH_STORE_BUSY_MS)
        .zip(now_micros())
        .ok_or(())
        .and_then(|(health, now)| repair_delay(&health, now));
    if schedule.should_repair(started, delay) {
        let _ = repair(config, reads);
    }
}

#[cfg(test)]
#[path = "daemon_edge_activity_repair_tests.rs"]
mod tests;
