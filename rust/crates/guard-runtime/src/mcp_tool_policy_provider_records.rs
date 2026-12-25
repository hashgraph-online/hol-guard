//! What the provider floor leaves in the store once the call has its answer: the lookups to queue,
//! the effect the noise view counts, and the comparisons of a capability that only records
//! findings (BPN-T100).

use std::time::{Duration, Instant};

use rusqlite::Connection;

use super::{questions, queue_lookups, with_store_wait};
use crate::policy_decision_lookup_op::open_lookup_connection;
use crate::provider_integration_compared::{record_compared_answer, ComparedAnswer};
use crate::provider_integration_noise::{record_provider_effect, EffectRecord};
use crate::provider_script_set::ScriptSet;

/// The longest the decision path waits for the store to queue a lookup request.
#[cfg(not(test))]
pub(super) const QUEUE_BUSY_WAIT: Duration = Duration::from_millis(25);
/// Tests check what is written, not how fast a busy machine writes it.
#[cfg(test)]
pub(super) const QUEUE_BUSY_WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct Records {
    pub(super) effect: Option<EffectRecord>,
    pub(super) compared: Vec<ComparedAnswer>,
}

/// What one call's provider questions leave to write.
#[derive(Default)]
pub(crate) struct AfterFloor {
    origin: String,
    now_ms: u64,
    missing: Vec<String>,
    records: Records,
    scripts: Option<(ScriptSet, Vec<String>, Records)>,
}

impl AfterFloor {
    pub(super) fn new(origin: &str, now_ms: u64) -> Self {
        Self {
            origin: origin.to_owned(),
            now_ms,
            ..Self::default()
        }
    }

    pub(super) fn site(&mut self, missing: Vec<String>, records: Records) {
        self.missing = missing;
        self.records = records;
    }

    pub(super) fn scripts(
        &mut self,
        set: Option<ScriptSet>,
        missing: Vec<String>,
        records: Records,
    ) {
        self.scripts = set.map(|set| (set, missing, records));
    }

    /// Notes that Guard itself stopped the call after the provider floor, by a saved block for
    /// example. The floor compared its answers with what Guard had decided until then.
    pub(crate) fn stopped_later(&mut self) {
        let scripts = self.scripts.as_mut().map(|(_, _, records)| records);
        for records in std::iter::once(&mut self.records).chain(scripts) {
            for answer in &mut records.compared {
                answer.guard_stopped = true;
            }
        }
    }

    fn is_empty(&self) -> bool {
        let empty = |missing: &[String], records: &Records| {
            missing.is_empty() && records.effect.is_none() && records.compared.is_empty()
        };
        empty(&self.missing, &self.records)
            && self
                .scripts
                .as_ref()
                .is_none_or(|(_, missing, records)| empty(missing, records))
    }

    /// Writes it all, sharing one wait of [`QUEUE_BUSY_WAIT`]. `allowed` says the call went through
    /// in the end: a stop of Guard's own that an approval settled is then no comparison, because
    /// the person's answer decided the call.
    ///
    /// The relay decides on a connection it opened to read, so the writes get one of their own.
    pub(crate) fn write(mut self, connection: &Connection, allowed: bool) {
        if allowed {
            let scripts = self.scripts.as_mut().map(|(_, _, records)| records);
            for records in std::iter::once(&mut self.records).chain(scripts) {
                records.compared.retain(|answer| !answer.guard_stopped);
            }
        }
        if self.is_empty() {
            return;
        }
        if !connection.is_readonly("main").unwrap_or(true) {
            self.write_to(connection);
        } else if let Some(store) = connection
            .path()
            .and_then(|path| open_lookup_connection(path).ok())
        {
            self.write_to(&store);
        }
    }

    fn write_to(&self, connection: &Connection) {
        let deadline = Instant::now() + QUEUE_BUSY_WAIT;
        let now_ms = self.now_ms;
        queue_lookups(connection, &self.missing, &self.origin, now_ms, deadline);
        write(connection, &self.records, now_ms, deadline);
        if let Some((set, missing, records)) = &self.scripts {
            questions::queue_lookups(connection, missing, set, now_ms, deadline);
            write(connection, records, now_ms, deadline);
        }
    }
}

/// Writes `records`, waiting for the store no later than `deadline` across all of them. A record
/// that cannot be written is dropped: it never changes or delays the decision beyond that wait.
fn write(connection: &Connection, records: &Records, now_ms: u64, deadline: Instant) {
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
