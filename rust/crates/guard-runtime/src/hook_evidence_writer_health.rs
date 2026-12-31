//! Writer health projection without consuming client-owned signals.

use std::path::Path;
use std::sync::TryLockError;

use serde_json::{json, Value};

use super::registry::{canonical_home, slot};

/// The writer's counters for the daemon's health details, without taking
/// the signals its client reads: a health read must not swallow a policy
/// mutation or a fatal store error.
pub(crate) fn health_stats(guard_home: &Path) -> Value {
    // Never waits on a slot that is starting or draining a writer.
    let slot = slot(&canonical_home(guard_home));
    let held = match slot.writer.try_lock() {
        Ok(held) => Some(held),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    };
    let payload = held
        .as_ref()
        .and_then(|held| held.as_ref())
        .map(|resident| {
            let stats = resident.writer.stats();
            json!({
                "queued": stats.queued,
                "queued_bytes": stats.queued_bytes,
                "accepted": stats.accepted,
                "processed": stats.processed,
                "dropped": stats.dropped,
                "failures": stats.failures,
                "recovered": stats.recovered,
                "durable_pending": stats.durable_pending,
                "degraded": stats.degraded,
                "running": stats.running,
                "receipt_accepted": stats.receipt_accepted,
                "receipt_processed": stats.receipt_processed,
                "receipt_deduped": stats.receipt_deduped,
                "receipt_dropped": stats.receipt_dropped,
                "receipt_failures": stats.receipt_failures,
                "receipt_durable_pending": stats.receipt_durable_pending,
                "started": true,
            })
        })
        .unwrap_or_else(idle_stats);
    public_health(payload)
}

fn public_health(mut payload: Value) -> Value {
    if let Some(fields) = payload.as_object_mut() {
        fields.remove("policy_mutations");
        fields.remove("store_fatal");
    }
    payload
}

/// An unreachable writer is a health fault, unlike an unused writer.
pub(crate) fn unreachable_health() -> Value {
    let mut payload = public_health(idle_stats());
    payload["started"] = Value::Bool(true);
    payload["degraded"] = Value::Bool(true);
    payload
}

/// A writer that was never started has nothing queued and is not running.
pub(super) fn idle_stats() -> Value {
    json!({
        "queued": 0,
        "queued_bytes": 0,
        "accepted": 0,
        "processed": 0,
        "dropped": 0,
        "failures": 0,
        "recovered": 0,
        "durable_pending": 0,
        "degraded": false,
        "running": false,
        "receipt_accepted": 0,
        "receipt_processed": 0,
        "receipt_deduped": 0,
        "receipt_dropped": 0,
        "receipt_failures": 0,
        "receipt_durable_pending": 0,
        "policy_mutations": 0,
        "store_fatal": Value::Null,
        // Nothing has asked this home for a writer yet. A reader that treats
        // `running: false` as a fault needs to tell that apart from a writer
        // that was started and then stopped running.
        "started": false,
    })
}
