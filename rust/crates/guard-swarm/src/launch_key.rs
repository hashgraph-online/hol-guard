//! Encrypted journal lookup key for a resident launch. Never a launch grant.
use super::{digest, replay, Launch, Service};
use std::time::{Duration, Instant};

/// Native host limits. The ordinary Swarm request schema cannot supply or
/// remove them. A bounded launch covers a single turn, including startup.
#[derive(Clone, Copy, serde::Serialize)]
pub struct RunLimits {
    pub budget_seconds: u64,
    pub deadline_ms: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Cutoff {
    wall_ms: u64,
    monotonic: Instant,
}

impl Cutoff {
    pub(crate) fn expired(self) -> bool {
        crate::now_ms() >= self.wall_ms || Instant::now() >= self.monotonic
    }
}

impl RunLimits {
    pub(super) fn cutoff(self) -> Result<Cutoff, &'static str> {
        let start = Instant::now();
        let remaining = self.deadline_ms.saturating_sub(crate::now_ms());
        let budget = Duration::from_secs(self.budget_seconds.min(24 * 60 * 60));
        let duration = budget.min(Duration::from_millis(remaining));
        if duration.is_zero() {
            return Err("swarm_work_expired");
        }
        Ok(Cutoff {
            wall_ms: self.deadline_ms,
            monotonic: start + duration,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchKey {
    epoch: String,
    request_id: String,
    pub(super) fingerprint: String,
}

impl LaunchKey {
    pub(super) fn run_id(&self) -> Result<String, &'static str> {
        if self.fingerprint.len() != 64
            || !self.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            || !crate::valid_id(&self.request_id)
        {
            return Err("swarm_request_invalid");
        }
        Ok(format!("run-{}", &self.fingerprint[..32]))
    }
}

impl Service {
    /// The local digest binds the terminal event window to one managed turn.
    pub fn bounded_result_digest(&self, key: &LaunchKey) -> Result<String, &'static str> {
        self.check_epoch(&key.epoch)?;
        let id = key.run_id()?;
        let registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        let agent = replay(&registry, &key.request_id, &key.fingerprint, true)?
            .ok_or("swarm_unknown_run")?;
        let run = registry.runs.get(&id).ok_or("swarm_unknown_run")?;
        if agent.id != id
            || run.active
            || run.cutoff.is_none()
            || !matches!(
                agent.state,
                crate::AgentState::Completed | crate::AgentState::AwaitingInput
            )
        {
            return Err("swarm_request_conflict");
        }
        digest(&(
            "guard-swarm-bounded-result/v1",
            key,
            agent.state,
            &run.events,
        ))
    }

    /// Apply a local control only to the exact bounded launch. Consult
    /// the current revision again after a race, never a different run.
    pub fn control_bounded(
        &self,
        key: &LaunchKey,
        interrupt: bool,
    ) -> Result<crate::LaunchReceipt, &'static str> {
        self.check_epoch(&key.epoch)?;
        let id = key.run_id()?;
        let revision = {
            let registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
            let agent = replay(&registry, &key.request_id, &key.fingerprint, true)?
                .ok_or("swarm_unknown_run")?;
            if agent.id != id
                || registry
                    .runs
                    .get(&id)
                    .is_none_or(|run| run.cutoff.is_none())
            {
                return Err("swarm_request_conflict");
            }
            if matches!(
                agent.state,
                crate::AgentState::Completed
                    | crate::AgentState::AwaitingInput
                    | crate::AgentState::Failed
            ) {
                None
            } else if (interrupt && agent.controls.interrupt) || (!interrupt && agent.controls.stop)
            {
                Some(agent.revision)
            } else {
                None
            }
        };
        if let Some(expected_revision) = revision {
            let action = if interrupt { "interrupt" } else { "stop" };
            self.action(crate::Action {
                request_id: digest(&("guard-swarm-bounded-control/v1", key, action))?,
                epoch: key.epoch.clone(),
                run_id: id,
                expected_revision,
                action: action.into(),
                text: None,
            })?;
        }
        self.launch_receipt(key)?.ok_or("swarm_unknown_run")
    }

    /// Called only by the native host after its approval and handoff checks.
    /// No new Dashboard launch verb is exposed.
    pub fn launch_bounded(
        &self,
        request: Launch,
        limits: RunLimits,
    ) -> Result<crate::Agent, &'static str> {
        self.launch_inner(request, Some(limits))
    }

    /// Reconcile an uncertain launch without admitting another run. A missing
    /// receipt can still mean the first request is in flight.
    pub fn launch_receipt(
        &self,
        key: &LaunchKey,
    ) -> Result<Option<crate::LaunchReceipt>, &'static str> {
        self.check_epoch(&key.epoch)?;
        let run_id = key.run_id()?;
        let registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        let Some(agent) = replay(&registry, &key.request_id, &key.fingerprint, true)? else {
            return Ok(None);
        };
        if agent.id != run_id {
            return Err("swarm_request_conflict");
        }
        Ok(Some(crate::LaunchReceipt {
            run_digest: digest(&("guard-swarm-run/v1", &self.epoch, &agent.id))?,
            state: agent.state,
        }))
    }
}

impl Launch {
    /// Commit the limits to the same immutable key checked on launch replay.
    pub fn bounded_receipt_key(&self, limits: RunLimits) -> Result<LaunchKey, &'static str> {
        self.validate()?;
        if limits.budget_seconds == 0 || limits.deadline_ms == 0 {
            return Err("swarm_launch_invalid");
        }
        Ok(LaunchKey {
            epoch: self.epoch.clone(),
            request_id: self.request_id.clone(),
            fingerprint: digest(&("guard-swarm-bounded/v1", self, limits))?,
        })
    }

    pub fn receipt_key(&self) -> Result<LaunchKey, &'static str> {
        self.validate()?;
        Ok(LaunchKey {
            epoch: self.epoch.clone(),
            request_id: self.request_id.clone(),
            fingerprint: digest(self)?,
        })
    }
}
