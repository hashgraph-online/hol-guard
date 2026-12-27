//! Converge workspace publication for readiness probes and hook admission.

use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::publication_watch;
pub(super) use crate::hook_workspace_convergence::RegistrationReceipt;
use crate::hook_workspace_convergence::{
    self, registration_step, Convergence, Preparation, Registration, RegistrationStep, Step,
    MAX_ERROR_LENGTH, MAX_FAILURE_STREAK, MAX_PUBLICATION_WAIT,
};

pub(super) const VERSION: u64 = 2;

pub(super) fn refusal_envelope(failure: Option<Value>) -> Map<String, Value> {
    let mut reason =
        crate::hook_fail_closed_envelopes::contract()["library_refusals"]["prepare"].clone();
    if let Some(facts) = failure {
        reason["policy_failure"] = facts;
    }
    Map::from_iter([("fail_safe".to_owned(), reason)])
}

pub(super) fn ready(reply: &Map<String, Value>) -> bool {
    let Some(facts) = reply.get("workspace_preparation") else {
        // Previous library children publish their own fenced readiness result.
        return reply.get("prepared") == Some(&Value::Bool(true));
    };
    Preparation::deserialize(facts).is_ok_and(|facts| facts.ready())
}

/// Why a readiness check did not find the workspace prepared.
#[derive(Debug, PartialEq)]
pub(super) enum Unready {
    /// The publisher answered: the last error it reported, and how long it
    /// has been failing.
    Refused(Option<String>, Option<Duration>),
    Unanswered,
}

/// Drive a cold workspace publication using small observations from the
/// worker. A previous worker handles the whole wait in its first reply.
pub(super) fn converge(
    deadline: Instant,
    mut call: impl FnMut(Value, Duration, Option<&RegistrationReceipt>) -> Option<Map<String, Value>>,
) -> Result<(), Unready> {
    let first_budget = deadline.saturating_duration_since(Instant::now());
    if first_budget.is_zero() {
        return Err(Unready::Unanswered);
    }
    let Some(reply) = call(json!({"action": "begin"}), first_budget, None) else {
        return Err(Unready::Unanswered);
    };
    match drive(deadline, reply, false, call) {
        Outcome::Ready => Ok(()),
        Outcome::Legacy(reply) if Instant::now() < deadline && ready(&reply) => Ok(()),
        Outcome::Refused(progress, failing) => Err(Unready::Refused(progress.last_error, failing)),
        // A previous worker does not say why it is not ready.
        Outcome::Legacy(_) | Outcome::Unanswered => Err(Unready::Unanswered),
    }
}

/// Prepare a hook inside its admission slot. The caller keeps the usual
/// reply grace for library transport. A terminal observation is rendered here.
pub(super) fn prepare_hook(
    deadline: Instant,
    mut call: impl FnMut(Value, Duration, Option<&RegistrationReceipt>) -> Option<Map<String, Value>>,
) -> Option<HookPreparation> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let reply = call(json!({"action": "begin"}), remaining, None)?;
    match drive(deadline, reply, true, &mut call) {
        Outcome::Ready => Some(HookPreparation::observed()),
        Outcome::Legacy(reply) => Some(HookPreparation {
            reply,
            observed_workspace_policy: false,
            failing: None,
        }),
        Outcome::Refused(progress, failing) => Some(HookPreparation::refused(progress, failing)),
        Outcome::Unanswered => None,
    }
}

pub(super) struct HookPreparation {
    pub(super) reply: Map<String, Value>,
    pub(super) observed_workspace_policy: bool,
    pub(super) failing: Option<Duration>,
}

impl HookPreparation {
    pub(super) fn observed() -> Self {
        Self {
            reply: Map::new(),
            observed_workspace_policy: true,
            failing: None,
        }
    }

    fn refused(progress: Convergence, failing: Option<Duration>) -> Self {
        let last_error = progress
            .last_error
            .filter(|error| error.chars().take(MAX_ERROR_LENGTH + 1).count() <= MAX_ERROR_LENGTH);
        let failure = json!({
            "last_error": last_error,
            "resident_failure_streak": progress.resident_failure_streak.min(MAX_FAILURE_STREAK),
        });
        Self {
            reply: refusal_envelope(Some(failure)),
            observed_workspace_policy: false,
            failing,
        }
    }
}

enum Outcome {
    Ready,
    Legacy(Map<String, Value>),
    Refused(Convergence, Option<Duration>),
    Unanswered,
}

fn drive(
    deadline: Instant,
    mut reply: Map<String, Value>,
    allow_late_ready: bool,
    mut call: impl FnMut(Value, Duration, Option<&RegistrationReceipt>) -> Option<Map<String, Value>>,
) -> Outcome {
    let Some(progress) = reply.get("workspace_convergence") else {
        return Outcome::Legacy(reply);
    };
    let Ok(mut progress) = Convergence::deserialize(progress) else {
        return Outcome::Unanswered;
    };
    let deadline = deadline.min(
        Instant::now() + Duration::from_millis(progress.remaining_ms).min(MAX_PUBLICATION_WAIT),
    );
    let mut after_begin = true;
    let mut expected = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Some(facts) = reply
            .get("workspace_preparation")
            .and_then(|facts| Preparation::deserialize(facts).ok())
        else {
            return Outcome::Unanswered;
        };
        if progress.closed {
            return Outcome::Refused(progress, publication_watch::failing(&reply));
        }
        let Ok(observed) = reply
            .get("workspace_registration")
            .map(Registration::deserialize)
            .transpose()
        else {
            return Outcome::Unanswered;
        };
        let step = match registration_step(observed, expected.as_ref(), after_begin, remaining) {
            Err(_) => return Outcome::Unanswered,
            Ok(RegistrationStep::Refuse) => {
                return Outcome::Refused(progress, publication_watch::failing(&reply))
            }
            Ok(RegistrationStep::Begin) => {
                expected = None;
                after_begin = true;
                json!({"action": "begin"})
            }
            Ok(RegistrationStep::Continue(receipt)) => {
                expected = receipt;
                let step = hook_workspace_convergence::select(
                    &facts,
                    &progress,
                    remaining,
                    after_begin,
                    allow_late_ready,
                );
                match step {
                    Step::Ready => return Outcome::Ready,
                    Step::Refuse => {
                        return Outcome::Refused(progress, publication_watch::failing(&reply))
                    }
                    Step::Wait { .. } | Step::Retry { .. } => {
                        after_begin = false;
                        json!(step)
                    }
                }
            }
        };
        let Some(next) = call(step, remaining, expected.as_ref()) else {
            return Outcome::Unanswered;
        };
        let Some(next_progress) = next
            .get("workspace_convergence")
            .and_then(|value| Convergence::deserialize(value).ok())
        else {
            return Outcome::Unanswered;
        };
        reply = next;
        progress = next_progress;
    }
}

#[cfg(test)]
#[path = "daemon_edge_workspace_preparation_lock_tests.rs"]
mod lock_tests;

#[cfg(test)]
#[path = "daemon_edge_workspace_preparation_tests.rs"]
mod tests;
