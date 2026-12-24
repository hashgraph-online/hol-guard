//! What one provider question leaves in the store after the decision: the effect the noise view
//! counts, and the comparisons of a capability that only records findings (BPN-T100).

use std::time::Instant;

use rusqlite::Connection;

use super::with_store_wait;
use crate::provider_integration_compared::{record_compared_answer, ComparedAnswer};
use crate::provider_integration_noise::{record_provider_effect, EffectRecord};

#[derive(Default)]
pub(super) struct Records {
    pub(super) effect: Option<EffectRecord>,
    pub(super) compared: Vec<ComparedAnswer>,
}

/// Writes `records`, waiting for the store no later than `deadline` across all of them. A record
/// that cannot be written is dropped: it never changes or delays the decision beyond that wait.
pub(super) fn write(connection: &Connection, records: &Records, now_ms: u64, deadline: Instant) {
    if records.effect.is_none() && records.compared.is_empty() {
        return;
    }
    with_store_wait(connection, || {
        let ready = || {
            let remaining = deadline.saturating_duration_since(Instant::now());
            !remaining.is_zero() && connection.busy_timeout(remaining).is_ok()
        };
        if let Some(effect) = records.effect.as_ref() {
            if ready() {
                let _ = record_provider_effect(connection, effect, now_ms);
            }
        }
        for answer in &records.compared {
            if !ready() {
                break;
            }
            let _ = record_compared_answer(connection, answer, now_ms);
        }
    });
}
