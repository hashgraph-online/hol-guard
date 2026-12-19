//! Choose the next workspace publication step from a publisher observation.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

const NUDGE_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const MAX_PUBLICATION_WAIT: Duration = Duration::from_secs(25);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preparation {
    acknowledged: bool,
    covered_by_ack: bool,
    overlay_pending: bool,
}

impl Preparation {
    pub(crate) fn ready(&self) -> bool {
        self.acknowledged && (self.covered_by_ack || !self.overlay_pending)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Convergence {
    pub(crate) closed: bool,
    can_wait: bool,
    can_nudge: bool,
    pub(crate) last_error: Option<String>,
    pub(crate) resident_failure_streak: u64,
    pub(crate) remaining_ms: u64,
}

#[derive(Debug, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub(crate) enum Step {
    Ready,
    Refuse,
    Wait { wait_ms: u64 },
    Retry { wait_ms: u64 },
}

pub(crate) fn select(
    facts: &Preparation,
    progress: &Convergence,
    remaining: Duration,
    after_begin: bool,
    allow_late_ready: bool,
) -> Step {
    if progress.closed {
        return Step::Refuse;
    }
    if facts.ready() && (allow_late_ready || !remaining.is_zero()) {
        return Step::Ready;
    }
    if !progress.can_wait
        || !crate::hook_policy_admission_op::waits_for_ack(
            progress.last_error.as_deref(),
            progress.resident_failure_streak,
        )
    {
        return Step::Refuse;
    }
    let wait = if progress.can_nudge {
        remaining.min(NUDGE_INTERVAL)
    } else {
        remaining
    };
    let wait_ms = u64::try_from(wait.as_millis()).unwrap_or_default();
    match (wait_ms, after_begin) {
        (0, _) => Step::Refuse,
        (_, true) => Step::Wait { wait_ms },
        (_, false) => Step::Retry { wait_ms },
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectWorkspaceStep {
    workspace_preparation: Preparation,
    workspace_convergence: Convergence,
    remaining_ms: u64,
    after_begin: bool,
}

impl DirectWorkspaceStep {
    pub(crate) fn response(&self) -> Result<Value, String> {
        let progress = &self.workspace_convergence;
        if progress.resident_failure_streak > 1_000_000
            || progress
                .last_error
                .as_ref()
                .is_some_and(|error| error.len() > 128 || error.chars().any(char::is_control))
        {
            return Err("hook_workspace_convergence_payload_invalid".to_owned());
        }
        // A direct publisher without a retry nudge uses one condition wait
        // for the whole remaining budget. It can still report an ACK on return.
        let remaining = if self.after_begin || progress.can_nudge {
            Duration::from_millis(self.remaining_ms.min(progress.remaining_ms))
                .min(MAX_PUBLICATION_WAIT)
        } else {
            Duration::ZERO
        };
        let step = select(
            &self.workspace_preparation,
            progress,
            remaining,
            self.after_begin,
            true,
        );
        serde_json::to_value(step).map_err(|_| "hook_workspace_convergence_response_invalid".into())
    }
}
