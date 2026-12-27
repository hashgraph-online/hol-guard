//! Record every contained run that reached its command, not only failures.
//!
//! A failed run is recorded as `contained_run_failed`. A run whose command
//! ran to an exit, zero or not, was recorded nowhere, so Guard could not say
//! how often the box was used, how long a contained command took or how
//! often a contained command failed. The sink now saves one small record per
//! run, and the resident's writer turns it into a `contained_run_finished`
//! event (see `friction-metrics.md`).
//!
//! The record is saved when the run is authorized to start, and saved again
//! under the same name when its command exits. A run that never reports its
//! exit (the sink was killed, the machine slept) still leaves its first
//! copy, which the writer records as `unfinished` once its sink has exited
//! and the run is past the sink's command ceiling; a run that fails before
//! its command starts removes it, and one that fails after it started is
//! saved with the failure's exit code.
//!
//! A run never waits on the resident: the record is saved to its own
//! directory and taken by the writer's next drain, the same way a failure the
//! resident did not take in time is. A finished copy waits a few seconds
//! first, so the denials the box logged for the run reach the collector
//! before the event is written. The record holds a run id, the harness, the
//! containment kind, the exit code and its class, the duration, how long each
//! stage around the command took (a count and microseconds per stage), what a
//! Linux box was built from (counts and fixed words), and when the run started
//! and was saved. It never holds the command, a path or
//! any output; the event adds the run's denial counts by class.

use guard_command::contained_stage_clock::StageTimes;
use guard_command::hook_evidence_writer::{
    RuntimeHookEvidenceSettlement, CONTAINED_RUN_FINISHED_EVENT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::spool::{self, Handling, Spooled};
use crate::contained_box_facts::BoxFacts;
use crate::contained_denial_collector::{self as collector, Capture};

pub(crate) const RUN_DIRECTORY: &str = "contained-runs.v1";
/// The longest duration a record carries: one day. A longer run is clamped.
const MAX_DURATION_MS: u64 = 24 * 60 * 60 * 1000;
/// How long a finished copy waits for the denials its run logged.
pub(crate) const DENIAL_SETTLE_MS: u64 = 3_000;
/// When a run with no exit can first be recorded as unfinished: the sink's
/// own ceiling of thirty minutes for one command, plus five. One run can
/// start more than one command, each under that ceiling, so a run whose sink
/// is still alive waits on, up to the one-day ceiling a record carries.
pub(crate) const UNFINISHED_AFTER_MS: u64 = 35 * 60 * 1000;
/// The class of a run that never reported its exit.
pub(crate) const UNFINISHED: &str = "unfinished";

/// One contained run that was authorized to start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContainedRun {
    /// Names the run. The box tags each denial with it, so the run's
    /// denials can be joined to it.
    pub(crate) run_id: String,
    pub(crate) occurred_at: String,
    pub(crate) harness: String,
    pub(crate) kind: String,
    /// `None` until the command exits.
    pub(crate) exit_code: Option<i32>,
    pub(crate) duration_ms: u64,
    /// Unix milliseconds.
    pub(crate) started_ms: u64,
    /// Unix milliseconds this copy was saved.
    pub(crate) saved_ms: u64,
    /// The sink's process id, so a run with no exit is never called
    /// unfinished while its sink is still running it.
    #[serde(default)]
    pub(crate) sink_pid: Option<u32>,
    /// Whether every sandboxed command the run started carried its denial
    /// tag. A run with an untagged command (a read-only route) cannot have
    /// its denials counted, so its capture is `unavailable`, never zero.
    #[serde(default)]
    pub(crate) denial_tagged: bool,
    /// How long each step before and after the command took: counts and
    /// microseconds per stage, nothing else. Empty until the command exits.
    #[serde(default, skip_serializing_if = "StageTimes::is_empty")]
    pub(crate) stages: StageTimes,
    /// What the run's Linux boxes were built from. Empty on other hosts.
    #[serde(default, skip_serializing_if = "BoxFacts::is_empty")]
    pub(crate) box_facts: BoxFacts,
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

/// Remove the saved copy of a run that ended before its command started.
pub(crate) fn forget(guard_home: &std::path::Path, run: &ContainedRun) {
    spool::discard(guard_home, run);
}

impl ContainedRun {
    /// A record for a run that is starting at `started_ms`.
    pub(crate) fn started(
        run_id: String,
        occurred_at: String,
        harness: &str,
        kind: &str,
        started_ms: u64,
    ) -> Self {
        Self {
            run_id,
            occurred_at,
            harness: harness.to_owned(),
            kind: kind.to_owned(),
            exit_code: None,
            duration_ms: 0,
            started_ms,
            saved_ms: started_ms,
            sink_pid: Some(std::process::id()),
            denial_tagged: false,
            stages: StageTimes::default(),
            box_facts: BoxFacts::default(),
        }
    }

    /// This run, authorized to start at `now_ms`. The sink's own start-up and
    /// its first ask come before that, and no sandboxed command runs in them,
    /// so the denials to capture begin here.
    pub(crate) fn authorize(&mut self, now_ms: u64) {
        self.started_ms = self.started_ms.max(now_ms);
        self.saved_ms = self.saved_ms.max(self.started_ms);
    }

    /// This run with the stage timers its sink read when the command ended.
    pub(crate) fn with_stages(mut self, stages: StageTimes) -> Self {
        self.stages = stages;
        self
    }

    /// This run with what its sink counted about its Linux boxes.
    pub(crate) fn with_box_facts(mut self, facts: BoxFacts) -> Self {
        self.box_facts = facts;
        self
    }

    /// This run, ended with `exit_code` after `duration_ms`, saved at
    /// `saved_ms`. `denial_tagged` says whether every sandboxed command it
    /// started carried the run's denial tag.
    pub(crate) fn finished(
        mut self,
        occurred_at: String,
        kind: &str,
        exit_code: i32,
        duration_ms: u128,
        saved_ms: u64,
        denial_tagged: bool,
    ) -> Self {
        self.denial_tagged = denial_tagged;
        self.occurred_at = occurred_at;
        kind.clone_into(&mut self.kind);
        self.exit_code = Some(exit_code);
        self.duration_ms = u64::try_from(duration_ms)
            .unwrap_or(MAX_DURATION_MS)
            .min(MAX_DURATION_MS);
        self.saved_ms = saved_ms.max(self.started_ms);
        self
    }

    /// The exit class, or `unfinished` for a run with no exit.
    pub(crate) fn class(&self) -> &'static str {
        self.exit_code.map_or(UNFINISHED, exit_class)
    }

    /// How a drain at `now_ms` handles this copy. `alive` says whether a
    /// process id is still running.
    pub(crate) fn handling_at(&self, now_ms: u64, alive: impl Fn(u32) -> bool) -> Handling {
        let due = match self.exit_code {
            Some(_) => self.saved_ms.saturating_add(DENIAL_SETTLE_MS),
            None => self.started_ms.saturating_add(UNFINISHED_AFTER_MS),
        };
        let running = self.exit_code.is_none()
            && now_ms < self.started_ms.saturating_add(MAX_DURATION_MS)
            && self.sink_pid.is_some_and(alive);
        if now_ms < due || running {
            Handling::Keep
        } else {
            Handling::Submit
        }
    }

    /// Whether a drain now would record this copy.
    pub(crate) fn due_now(&self) -> bool {
        self.handling_at(collector::now_ms(), process_alive) == Handling::Submit
    }

    /// The event for this run with what the collector saw of its denials.
    pub(crate) fn event_with(&self, capture: &Capture) -> Map<String, Value> {
        let mut event = Map::new();
        event.insert("run_id".to_owned(), json!(self.run_id));
        event.insert("harness".to_owned(), json!(self.harness));
        event.insert("kind".to_owned(), json!(self.kind));
        event.insert("exit_code".to_owned(), json!(self.exit_code));
        event.insert("exit_class".to_owned(), json!(self.class()));
        event.insert("duration_ms".to_owned(), json!(self.duration_ms));
        if !self.stages.is_empty() {
            event.insert("stages".to_owned(), json!(self.stages));
        }
        if !self.box_facts.is_empty() {
            event.insert("box_facts".to_owned(), json!(self.box_facts));
        }
        event.insert("denial_capture".to_owned(), json!(capture.source));
        let denials = capture.denials.as_ref();
        event.insert(
            "denial_count".to_owned(),
            json!(denials.map(|denials| denials.count)),
        );
        if let Some(denials) = denials {
            event.insert(
                "denials_by_operation".to_owned(),
                json!(denials.by_operation),
            );
            event.insert("denials_by_path".to_owned(), json!(denials.by_path));
            event.insert(
                "network_denials_by_client".to_owned(),
                json!(denials.network_by_client),
            );
        }
        event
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
            && self.saved_ms >= self.started_ms
    }

    fn event(&self) -> Map<String, Value> {
        if !self.denial_tagged {
            return self.event_with(&Capture::unavailable());
        }
        self.event_with(&collector::capture(&self.run_id, self.started_ms))
    }

    fn occurred_at(&self) -> &str {
        &self.occurred_at
    }

    /// A run is only ever saved, never sent live. A finished copy waits for
    /// its denials, and a copy with no exit waits until the run could no
    /// longer be going.
    fn handling(&self, _now: RuntimeHookEvidenceSettlement) -> Handling {
        self.handling_at(collector::now_ms(), process_alive)
    }

    /// One name per run, so the finished copy replaces the started one.
    fn file_stem(&self) -> Option<String> {
        Some(format!("{:016}-{}", self.started_ms, self.run_id))
    }
}

/// Whether process `pid` is still running. A pid that cannot be proven gone
/// counts as running; the one-day ceiling still ends the wait.
fn process_alive(pid: u32) -> bool {
    crate::onefile_extraction_reclaim::pid_alive(i64::from(pid))
}

#[cfg(test)]
#[path = "hook_evidence_contained_run_tests.rs"]
mod tests;
