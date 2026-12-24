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

use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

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
/// Installed files that disagree stay that way across a restart.
const NEEDS_REINSTALL: &str = "native_command_program_binding_mismatch";

/// What one hook learned about its policy.
#[derive(Clone, Copy)]
pub(in crate::daemon_edge) enum Outcome<'a> {
    Ready,
    Refused(Option<&'a str>),
    Unanswered,
}

#[derive(Default)]
struct State {
    refusing_since: Option<Instant>,
    refusals: u64,
    answered: bool,
    last_error: Option<String>,
    ready_since: Option<Instant>,
    restarts: u32,
    restarted_at: Option<Instant>,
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
        let error = match outcome {
            Outcome::Ready => {
                state.refusing_since = None;
                state.refusals = 0;
                state.answered = false;
                state.last_error = None;
                let ready_since = *state.ready_since.get_or_insert(now);
                if now.saturating_duration_since(ready_since) >= STABLE {
                    state.restarts = 0;
                }
                return false;
            }
            Outcome::Refused(error) => {
                state.answered = true;
                error
            }
            Outcome::Unanswered => None,
        };
        state.ready_since = None;
        state.refusals = state.refusals.saturating_add(1);
        if let Some(error) = error {
            state.last_error = Some(error.to_owned());
        }
        let since = *state.refusing_since.get_or_insert(now);
        let patience = if state.answered {
            STUCK_AFTER
        } else {
            SILENT_AFTER
        };
        let cooling = state
            .restarted_at
            .is_some_and(|at| now.saturating_duration_since(at) < cooldown(state.restarts));
        if state.refusals < STUCK_REFUSALS
            || now.saturating_duration_since(since) < patience
            || state.last_error.as_deref() == Some(NEEDS_REINSTALL)
            || cooling
        {
            return false;
        }
        restarted(&mut state, now);
        true
    }

    /// A person asked for a repair: `true` when hooks are being refused, with
    /// no wait and no cooldown.
    pub(in crate::daemon_edge) fn repair_requested(&self, now: Instant) -> bool {
        let mut state = self.state();
        if state.refusing_since.is_none() {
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
            .refusing_since
            .map(|since| now.saturating_duration_since(since).as_secs());
        let name = match refused {
            Some(_) if repairing => "repairing",
            Some(_) if state.refusals >= STUCK_REFUSALS => "stuck",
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
    // The replacement gets the full wait before it is judged stuck too.
    state.refusing_since = Some(now);
    state.refusals = 0;
    state.answered = false;
}

fn cooldown(restarts: u32) -> Duration {
    COOLDOWN_MIN
        .saturating_mul(1 << restarts.saturating_sub(1).min(16))
        .min(COOLDOWN_MAX)
}

/// The one watch of this process, which serves one Guard home.
pub(in crate::daemon_edge) fn shared() -> &'static Watch {
    static WATCH: OnceLock<Watch> = OnceLock::new();
    WATCH.get_or_init(Watch::default)
}

#[cfg(test)]
#[path = "daemon_edge_publication_watch_tests.rs"]
mod tests;
