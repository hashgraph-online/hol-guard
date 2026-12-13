//! Record every contained run that ran its command, not only the failures.
//!
//! A failed run is recorded as `contained_run_failed`. A run whose command
//! ran to an exit, zero or not, was recorded nowhere, so Guard could not say
//! how often the box was used, how long a contained command took or how
//! often a contained command failed. The sink now saves one small record per
//! finished run, and the resident's writer turns it into a
//! `contained_run_finished` event (see `friction-metrics.md`).
//!
//! A finished run never waits on the resident: the record is saved to its
//! own directory and taken by the writer's next drain, the same way a
//! failure the resident did not take in time is. The record holds a run id,
//! the harness, the containment kind, the exit code and its class, and the
//! duration. It never holds the command, a path or any output.

use guard_command::hook_evidence_writer::{
    RuntimeHookEvidenceSettlement, CONTAINED_RUN_FINISHED_EVENT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::spool::{self, Handling, Spooled};

pub(crate) const RUN_DIRECTORY: &str = "contained-runs.v1";
/// The longest duration a record carries: one day. A longer run is clamped.
const MAX_DURATION_MS: u64 = 24 * 60 * 60 * 1000;

/// One contained run whose command ran to an exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContainedRun {
    /// Names the run, so later evidence about the same run (a denial the box
    /// logged, for one) can be joined to it.
    pub(crate) run_id: String,
    pub(crate) occurred_at: String,
    pub(crate) harness: String,
    pub(crate) kind: String,
    pub(crate) exit_code: i32,
    pub(crate) duration_ms: u64,
}

/// What an exit code says about how the command ended.
///
/// `126` and `127` are the shell's "found but not runnable" and "not found",
/// which inside a box usually mean an executable the box hid. Codes above
/// 128 up to 128 plus the highest signal number are the shell's "killed by
/// a signal".
pub(crate) fn exit_class(code: i32) -> &'static str {
    match code {
        0 => "success",
        126 | 127 => "not_runnable",
        129..=192 => "signal",
        _ => "failure",
    }
}

/// Save `run` for the resident's writer. False when it was not saved.
pub(crate) fn record(guard_home: &std::path::Path, run: &ContainedRun) -> bool {
    spool::save(guard_home, run)
}

impl ContainedRun {
    /// A record for a run that ended with `exit_code` after `duration_ms`.
    pub(crate) fn finished(
        run_id: String,
        occurred_at: String,
        harness: &str,
        kind: &str,
        exit_code: i32,
        duration_ms: u128,
    ) -> Self {
        Self {
            run_id,
            occurred_at,
            harness: harness.to_owned(),
            kind: kind.to_owned(),
            exit_code,
            duration_ms: u64::try_from(duration_ms)
                .unwrap_or(MAX_DURATION_MS)
                .min(MAX_DURATION_MS),
        }
    }
}

impl Spooled for ContainedRun {
    const DIRECTORY: &'static str = RUN_DIRECTORY;
    const EVENT: &'static str = CONTAINED_RUN_FINISHED_EVENT;

    fn is_valid(&self) -> bool {
        super::is_failure_id(&self.run_id)
            && [&self.occurred_at, &self.harness, &self.kind]
                .into_iter()
                .all(|name| super::is_name(name))
            && self.duration_ms <= MAX_DURATION_MS
    }

    fn event(&self) -> Map<String, Value> {
        let mut event = Map::new();
        event.insert("run_id".to_owned(), json!(self.run_id));
        event.insert("harness".to_owned(), json!(self.harness));
        event.insert("kind".to_owned(), json!(self.kind));
        event.insert("exit_code".to_owned(), json!(self.exit_code));
        event.insert("exit_class".to_owned(), json!(exit_class(self.exit_code)));
        event.insert("duration_ms".to_owned(), json!(self.duration_ms));
        event
    }

    fn occurred_at(&self) -> &str {
        &self.occurred_at
    }

    /// A finished run is only ever saved, never sent live, so every copy is
    /// handed over.
    fn handling(&self, _now: RuntimeHookEvidenceSettlement) -> Handling {
        Handling::Submit
    }
}

#[cfg(test)]
#[path = "hook_evidence_contained_run_tests.rs"]
mod tests;
