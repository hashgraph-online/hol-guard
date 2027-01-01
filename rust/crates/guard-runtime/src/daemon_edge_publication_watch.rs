//! Notices when no hook can get its policy published, and restarts the two
//! Guard child processes that publish it.
//!
//! Those children live as long as the daemon, so a fault that stays inside one
//! of them used to refuse every tool call until a person updated or restarted
//! Guard, while the daemon itself still answered as healthy. Every hook already
//! learns whether its policy is ready; an unbroken run of refusals is the
//! signal. Restarting a child loses no decision: approvals, policies and
//! receipts are in the store, and hooks stay refused until a new process has
//! published.

use std::path::Path;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

/// Refusals in a row, and how long they must have lasted, before a restart.
/// Publication retries on its own well inside this.
const STUCK_REFUSALS: u64 = 3;
const STUCK_AFTER: Duration = Duration::from_secs(45);
/// A hook that got no answer at all may only have met a busy machine.
const SILENT_AFTER: Duration = Duration::from_secs(120);
/// The wait before another restart, doubled each time up to the maximum.
const COOLDOWN_MIN: Duration = Duration::from_secs(120);
const COOLDOWN_MAX: Duration = Duration::from_secs(1_800);
/// Healthy for this long, the next fault starts from the shortest cooldown.
const STABLE: Duration = Duration::from_secs(600);
/// How long hooks are told that Guard is repairing itself.
const REPAIRING: Duration = Duration::from_secs(60);
/// A fault that begins this long after the last refusal is a new one.
const QUIET: Duration = Duration::from_secs(60);
/// Installed files that disagree stay that way across a restart.
const NEEDS_REINSTALL: &str = "native_command_program_binding_mismatch";

/// Transient load/contention errors that should wait for `SILENT_AFTER`
/// rather than killing `library-serve` and `daemon-workers` at `STUCK_AFTER`.
fn is_transient_load_error(error: &str) -> bool {
    error == "native_client_timed_out"
        || error == "native_client_deadline_exceeded"
        || crate::hook_policy_admission_op::TRANSIENT_PUBLICATION_ERRORS.contains(&error)
}

/// How long ago the refusing publisher's latest fault began. One that never
/// published, or is of a previous version, does not say.
type Failing = Option<Duration>;

/// What one hook learned about its policy.
#[derive(Clone, Copy)]
pub(in crate::daemon_edge) enum Outcome<'a> {
    Ready,
    /// Refused with the publisher's own error. Without one the publisher is
    /// healthy as far as it knows and the fault may be this workspace's, so it
    /// counts as slowly as no answer: one ready hook elsewhere clears it.
    Refused(Option<&'a str>, Failing),
    Unanswered,
}

/// Reads that time from the publisher's reply. It stands beside the convergence
/// facts, which refuse fields that a previous version of either side does not
/// know.
pub(in crate::daemon_edge) fn failing(reply: &Map<String, Value>) -> Failing {
    let failing = reply.get("policy_failing_ms")?.as_u64()?;
    Some(Duration::from_millis(failing))
}

/// Hooks in a row that failed the same way.
#[derive(Clone, Copy, Default)]
struct Streak {
    since: Option<Instant>,
    count: u64,
    latest: Option<Instant>,
}

impl Streak {
    fn add(&mut self, now: Instant) {
        self.since.get_or_insert(now);
        self.latest = Some(now);
        self.count = self.count.saturating_add(1);
    }

    /// Records a transient/unanswered failure, resetting the streak if more
    /// than `max_gap` elapsed since the previous failure. Direct hooks do not
    /// report `Outcome::Ready` to the daemon, so isolated blips minutes apart
    /// across healthy operation would otherwise accumulate into a false
    /// `policy_publication_stuck` restart.
    fn add_within(&mut self, now: Instant, max_gap: Duration) {
        if self
            .latest
            .is_some_and(|latest| now.saturating_duration_since(latest) >= max_gap)
        {
            *self = Self::default();
        }
        self.add(now);
    }

    /// Whether it is long enough, in hooks and in time, to be a fault. The
    /// time ends at the last failure: a short burst does not grow afterwards.
    fn lasted(&self, patience: Duration) -> bool {
        self.count >= STUCK_REFUSALS
            && self
                .since
                .zip(self.latest)
                .is_some_and(|(since, latest)| latest.saturating_duration_since(since) >= patience)
    }
}

#[derive(Default)]
struct State {
    refused: Streak,
    silent: Streak,
    last_error: Option<String>,
    ready_since: Option<Instant>,
    /// The latest refusal or restart.
    troubled_at: Option<Instant>,
    restarts: u32,
    restarted_at: Option<Instant>,
}

impl State {
    fn refusing_since(&self) -> Option<Instant> {
        self.refused
            .since
            .into_iter()
            .chain(self.silent.since)
            .min()
    }

    /// The installed files agree again. Refusals a restart could not have
    /// fixed must not count towards one now.
    fn end_mismatch(&mut self) {
        if self.last_error.as_deref() == Some(NEEDS_REINSTALL) {
            self.refused = Streak::default();
        }
    }

    /// Forgets failures that the publishers recovered from unseen.
    ///
    /// Once the policy is published, most hooks are answered without coming
    /// here, so no ready hook ends the run, and short faults minutes apart
    /// would add up to a stuck Guard. A publisher whose fault began well after
    /// the last refusal has published in between. One that really is stuck
    /// reports a single unbroken failure, however rare the hooks are.
    fn end_recovered(&mut self, failing: Failing, now: Instant) {
        let Some((troubled_at, failing_since)) = self
            .troubled_at
            .zip(failing.and_then(|failing| now.checked_sub(failing)))
        else {
            return;
        };
        // Up to the new fault, not up to now: neither the time spent in it nor
        // a slow reply makes a lasting fault look like a new one.
        let quiet = failing_since.saturating_duration_since(troubled_at);
        if quiet < QUIET {
            return;
        }
        self.refused = Streak::default();
        self.silent = Streak::default();
        if quiet >= STABLE {
            self.restarts = 0;
        }
    }

    fn stuck(&self) -> bool {
        self.refused.lasted(STUCK_AFTER) || self.silent.lasted(SILENT_AFTER)
    }

    /// Whether the last failure is too old to say anything about now. A fault
    /// long enough to be a stuck Guard is believed for longer.
    fn outdated(&self, now: Instant) -> bool {
        let believed = if self.stuck() { STABLE } else { QUIET };
        self.troubled_at
            .is_some_and(|at| now.saturating_duration_since(at) >= believed)
    }

    /// Whether a restart can help. Files that disagree need more than one, but
    /// publishers that stopped answering are restarted all the same.
    fn restartable(&self) -> bool {
        self.silent.lasted(SILENT_AFTER)
            || (self.refused.lasted(STUCK_AFTER)
                && self.last_error.as_deref() != Some(NEEDS_REINSTALL))
    }
}

#[derive(Default)]
pub(in crate::daemon_edge) struct Watch(Mutex<State>);

impl Watch {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records one outcome; `true` when the publishers must be restarted now.
    pub(in crate::daemon_edge) fn observe(&self, outcome: Outcome<'_>, now: Instant) -> bool {
        let mut state = self.state();
        // Hooks take the time before the lock, so they can arrive out of order.
        let now = state.troubled_at.map_or(now, |at| now.max(at));
        match outcome {
            Outcome::Ready => {
                state.refused = Streak::default();
                state.silent = Streak::default();
                state.last_error = None;
                let ready_since = *state.ready_since.get_or_insert(now);
                if now.saturating_duration_since(ready_since) >= STABLE {
                    state.restarts = 0;
                }
                return false;
            }
            Outcome::Refused(Some(error), failing) => {
                state.end_recovered(failing, now);
                if error != NEEDS_REINSTALL {
                    state.end_mismatch();
                }
                if is_transient_load_error(error) {
                    if failing.is_none() {
                        state.silent.add_within(now, SILENT_AFTER);
                    } else {
                        state.silent.add(now);
                    }
                } else {
                    state.refused.add(now);
                }
                state.last_error = Some(error.to_owned());
            }
            Outcome::Refused(None, failing) => {
                state.end_recovered(failing, now);
                state.end_mismatch();
                state.silent.add(now);
                state.last_error = None;
            }
            Outcome::Unanswered => state.silent.add_within(now, SILENT_AFTER),
        }
        state.ready_since = None;
        state.troubled_at = Some(now);
        let cooling = state
            .restarted_at
            .is_some_and(|at| now.saturating_duration_since(at) < cooldown(state.restarts));
        if cooling || !state.restartable() {
            return false;
        }
        restarted(&mut state, now);
        true
    }

    /// A person asked for a repair: `true` when hooks are being refused, with
    /// no wait and no cooldown.
    pub(in crate::daemon_edge) fn repair_requested(&self, now: Instant) -> bool {
        let mut state = self.state();
        if state.refusing_since().is_none() {
            return false;
        }
        restarted(&mut state, now);
        true
    }

    /// Whether a restart is recent enough that a refused hook should wait for
    /// it rather than ask anyone for help.
    pub(in crate::daemon_edge) fn repairing(&self, now: Instant) -> bool {
        self.state()
            .restarted_at
            .is_some_and(|at| now.saturating_duration_since(at) < REPAIRING)
    }

    /// The `policy_publication` object in the daemon's health details.
    pub(in crate::daemon_edge) fn health(&self, now: Instant) -> Value {
        let repairing = self.repairing(now);
        let state = self.state();
        let refused = state
            .refusing_since()
            .filter(|_| !state.outdated(now))
            .map(|since| now.saturating_duration_since(since).as_secs());
        let name = match refused {
            Some(_) if repairing => "repairing",
            Some(_) if state.stuck() => "stuck",
            Some(_) => "retrying",
            None if state.ready_since.is_some() => "ready",
            None => "unknown",
        };
        json!({
            "state": name,
            "refused_seconds": refused,
            "last_error": refused.and(state.last_error.as_deref()),
            "self_repairs": state.restarts,
        })
    }
}

fn restarted(state: &mut State, now: Instant) {
    state.restarts = state.restarts.saturating_add(1);
    state.restarted_at = Some(now);
    state.troubled_at = Some(now);
    // The replacement gets the full wait before it is judged stuck too.
    state.refused = Streak {
        since: Some(now),
        count: 0,
        latest: None,
    };
    state.silent = Streak::default();
}

fn cooldown(restarts: u32) -> Duration {
    COOLDOWN_MIN
        .saturating_mul(1 << restarts.saturating_sub(1).min(16))
        .min(COOLDOWN_MAX)
}

/// A repair asked for while hooks are refused replaces the processes that
/// publish their policy, even though the daemon itself answers.
pub(in crate::daemon_edge) fn repair(guard_home: &Path, answer: &mut Value) {
    if !shared().repair_requested(Instant::now()) {
        return;
    }
    super::library::restart_publishers(guard_home, "repair_requested");
    if let Some(cleared) = answer.get_mut("cleared").and_then(Value::as_array_mut) {
        cleared.push(Value::from("policy_publishers"));
    }
}

/// The one watch of this process, which serves one Guard home.
pub(in crate::daemon_edge) fn shared() -> &'static Watch {
    static WATCH: OnceLock<Watch> = OnceLock::new();
    WATCH.get_or_init(Watch::default)
}

#[cfg(test)]
#[path = "daemon_edge_publication_watch_tests.rs"]
mod tests;
