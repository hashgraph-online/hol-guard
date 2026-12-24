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

use serde_json::{json, Value};

use crate::policy_store::policy_store_direct_lane::{
    DIRECT_LANE_ACK_DIRECTORY, DIRECT_LANE_ACK_FILE_NAME,
};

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
/// With no refusal for this long, publishers that have acknowledged their
/// policy since the last one have recovered.
const QUIET: Duration = Duration::from_secs(60);
/// Installed files that disagree stay that way across a restart.
const NEEDS_REINSTALL: &str = "native_command_program_binding_mismatch";

/// What one hook learned about its policy.
#[derive(Clone, Copy)]
pub(in crate::daemon_edge) enum Outcome<'a> {
    Ready,
    /// Refused with the publisher's own error. Without one the publisher is
    /// healthy as far as it knows and the fault may be this workspace's, so it
    /// counts as slowly as no answer: one ready hook elsewhere clears it.
    Refused(Option<&'a str>),
    Unanswered,
}

/// Hooks in a row that failed the same way.
#[derive(Clone, Copy, Default)]
struct Streak {
    since: Option<Instant>,
    count: u64,
}

impl Streak {
    fn add(&mut self, now: Instant) {
        self.since.get_or_insert(now);
        self.count = self.count.saturating_add(1);
    }

    /// Whether it is long enough, in hooks and in time, to be a fault.
    fn lasted(&self, patience: Duration, now: Instant) -> bool {
        self.count >= STUCK_REFUSALS
            && self
                .since
                .is_some_and(|since| now.saturating_duration_since(since) >= patience)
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

    fn stuck(&self, now: Instant) -> bool {
        self.refused.lasted(STUCK_AFTER, now) || self.silent.lasted(SILENT_AFTER, now)
    }

    /// Whether a restart can help. Files that disagree need more than one, but
    /// publishers that stopped answering are restarted all the same.
    fn restartable(&self, now: Instant) -> bool {
        self.silent.lasted(SILENT_AFTER, now)
            || (self.refused.lasted(STUCK_AFTER, now)
                && self.last_error.as_deref() != Some(NEEDS_REINSTALL))
    }
}

#[derive(Default)]
pub(in crate::daemon_edge) struct Watch(Mutex<State>);

impl Watch {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets refusals that the publishers have recovered from.
    ///
    /// Once the policy is published, most hooks are answered without coming
    /// here, so no ready hook ends the run. Short faults minutes apart would
    /// add up to a stuck Guard. The publishers renew their acknowledgement
    /// only while their policy is current, so one renewed after the last
    /// refusal is as good as a ready hook. A fault still being hit is left
    /// alone, whatever the acknowledgement says.
    pub(in crate::daemon_edge) fn settle(&self, guard_home: &Path, now: Instant) {
        self.settle_with(now, || acknowledged_at(guard_home, now));
    }

    fn settle_with(&self, now: Instant, acknowledged_at: impl FnOnce() -> Option<Instant>) {
        let mut state = self.state();
        let Some(troubled_at) = state.troubled_at else {
            return;
        };
        let quiet = now.saturating_duration_since(troubled_at);
        if quiet < QUIET || state.refusing_since().is_none() {
            return;
        }
        let Some(ready_since) = acknowledged_at().filter(|at| *at > troubled_at) else {
            return;
        };
        state.refused = Streak::default();
        state.silent = Streak::default();
        state.last_error = None;
        state.ready_since = Some(ready_since);
        if quiet >= STABLE {
            state.restarts = 0;
        }
    }

    /// Records one outcome; `true` when the publishers must be restarted now.
    pub(in crate::daemon_edge) fn observe(&self, outcome: Outcome<'_>, now: Instant) -> bool {
        let mut state = self.state();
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
            Outcome::Refused(Some(error)) => {
                if error != NEEDS_REINSTALL {
                    state.end_mismatch();
                }
                state.refused.add(now);
                state.last_error = Some(error.to_owned());
            }
            Outcome::Refused(None) => {
                state.end_mismatch();
                state.silent.add(now);
                state.last_error = None;
            }
            Outcome::Unanswered => state.silent.add(now),
        }
        state.ready_since = None;
        state.troubled_at = Some(now);
        let cooling = state
            .restarted_at
            .is_some_and(|at| now.saturating_duration_since(at) < cooldown(state.restarts));
        if cooling || !state.restartable(now) {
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
            .map(|since| now.saturating_duration_since(since).as_secs());
        let name = match refused {
            Some(_) if repairing => "repairing",
            Some(_) if state.stuck(now) => "stuck",
            Some(_) => "retrying",
            None if state.ready_since.is_some() => "ready",
            None => "unknown",
        };
        json!({
            "state": name,
            "refused_seconds": refused,
            "last_error": state.last_error,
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
    };
    state.silent = Streak::default();
}

/// When the publishers last acknowledged that their policy is current.
fn acknowledged_at(guard_home: &Path, now: Instant) -> Option<Instant> {
    let path = guard_home
        .join("native-runtime")
        .join(DIRECT_LANE_ACK_DIRECTORY)
        .join(DIRECT_LANE_ACK_FILE_NAME);
    let written = std::fs::symlink_metadata(path).ok()?.modified().ok()?;
    now.checked_sub(written.elapsed().ok()?)
}

fn cooldown(restarts: u32) -> Duration {
    COOLDOWN_MIN
        .saturating_mul(1 << restarts.saturating_sub(1).min(16))
        .min(COOLDOWN_MAX)
}

/// A repair asked for while hooks are refused replaces the processes that
/// publish their policy, even though the daemon itself answers.
pub(in crate::daemon_edge) fn repair(guard_home: &Path, answer: &mut Value) {
    let now = Instant::now();
    shared().settle(guard_home, now);
    if !shared().repair_requested(now) {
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
