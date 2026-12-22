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
    pub(crate) planning: bool,
    wall_ms: u64,
    monotonic: Instant,
}

impl Cutoff {
    pub(crate) fn expired(self) -> bool {
        crate::now_ms() >= self.wall_ms || Instant::now() >= self.monotonic
    }
}

impl RunLimits {
    pub(super) fn cutoff(self, planning: bool) -> Result<Cutoff, &'static str> {
        let start = Instant::now();
        let remaining = self.deadline_ms.saturating_sub(crate::now_ms());
        let budget = Duration::from_secs(self.budget_seconds.min(24 * 60 * 60));
        let duration = budget.min(Duration::from_millis(remaining));
        if duration.is_zero() {
            return Err("swarm_work_expired");
        }
        Ok(Cutoff {
            planning,
            wall_ms: self.deadline_ms,
            monotonic: start + duration,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Deserialize, serde::Serialize)]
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

fn result_digest(key: &LaunchKey, run: &super::Run) -> Result<String, &'static str> {
    if run.active
        || run.bounded_key.as_ref() != Some(key)
        || !matches!(
            run.agent.state,
            crate::AgentState::Completed | crate::AgentState::AwaitingInput
        )
    {
        return Err("swarm_request_conflict");
    }
    digest(&(
        "guard-swarm-bounded-result/v1",
        key,
        run.agent.state,
        &run.events,
    ))
}

impl super::Registry {
    pub(crate) fn evict_inactive(&mut self, id: &str) -> Result<(), &'static str> {
        let run = self.runs.get(id).ok_or("swarm_unknown_run")?;
        if run.active {
            return Err("swarm_run_limit");
        }
        if let Some(key) = &run.bounded_key {
            let result = match run.agent.state {
                crate::AgentState::Completed | crate::AgentState::AwaitingInput => {
                    Some(result_digest(key, run)?)
                }
                _ => None,
            };
            self.retired.insert(key.clone(), (run.agent.state, result));
        }
        self.runs.remove(id);
        Ok(())
    }
}

impl Service {
    /// The local digest binds the terminal event window to one managed turn.
    pub fn bounded_result_digest(&self, key: &LaunchKey) -> Result<String, &'static str> {
        self.check_epoch(&key.epoch)?;
        let id = key.run_id()?;
        let registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        if let Some((_, result)) = registry.retired.get(key) {
            return result.clone().ok_or("swarm_request_conflict");
        }
        let agent = replay(&registry, &key.request_id, &key.fingerprint, true)?
            .ok_or("swarm_unknown_run")?;
        let run = registry.runs.get(&id).ok_or("swarm_unknown_run")?;
        if agent.id != id {
            return Err("swarm_request_conflict");
        }
        result_digest(key, run)
    }

    /// Authenticate the receipt, check liveness and commit the control
    /// under one registry lock. A bounded turn cannot resume, so a retry
    /// sees either a stopping worker or the immutable terminal outcome.
    pub fn control_bounded(
        &self,
        key: &LaunchKey,
        interrupt: bool,
    ) -> Result<crate::LaunchReceipt, &'static str> {
        self.check_epoch(&key.epoch)?;
        let id = key.run_id()?;
        let mut registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        if let Some((state, _)) = registry.retired.get(key) {
            return Ok(crate::LaunchReceipt {
                run_digest: digest(&("guard-swarm-run/v1", &self.epoch, &id))?,
                state: *state,
            });
        }
        let agent = replay(&registry, &key.request_id, &key.fingerprint, true)?
            .ok_or("swarm_unknown_run")?;
        let run = registry.runs.get_mut(&id).ok_or("swarm_unknown_run")?;
        if agent.id != id || run.cutoff.is_none() {
            return Err("swarm_request_conflict");
        }
        let run_digest = digest(&("guard-swarm-run/v1", &self.epoch, &id))?;
        if run.active && run.cancel == 0 {
            run.request_control(interrupt);
            run.agent.revision += 1;
            run.controls();
        }
        Ok(crate::LaunchReceipt {
            run_digest,
            state: run.agent.state,
        })
    }

    /// Called only by the native host after its approval and handoff checks.
    /// No new Dashboard launch verb is exposed.
    pub fn launch_bounded(
        &self,
        request: Launch,
        limits: RunLimits,
    ) -> Result<crate::Agent, &'static str> {
        self.launch_inner(request, Some(limits), false, |_| None)
    }

    /// A planning request cannot fall back to a tool-capable turn.
    pub fn launch_bounded_plan(
        &self,
        request: Launch,
        limits: RunLimits,
    ) -> Result<crate::Agent, &'static str> {
        self.launch_inner(request, Some(limits), true, |_| None)
    }

    /// Uses the same native resolver as discovery without relaxing the run limits.
    pub fn launch_bounded_with_fallback(
        &self,
        request: Launch,
        limits: RunLimits,
        planning: bool,
        fallback: impl FnOnce(&str) -> Option<std::path::PathBuf>,
    ) -> Result<crate::Agent, &'static str> {
        self.launch_inner(request, Some(limits), planning, fallback)
    }

    /// Reconcile an uncertain launch without admitting another run. A missing
    /// receipt can still mean the first request is in flight.
    pub fn launch_receipt(
        &self,
        key: &LaunchKey,
    ) -> Result<Option<crate::LaunchReceipt>, &'static str> {
        Ok(self.launch_observation(key)?.map(|(receipt, _)| receipt))
    }

    /// Read liveness and outcome atomically. A permission denial can be
    /// visible before the CLI exits and still be the final state afterwards.
    pub fn launch_observation(
        &self,
        key: &LaunchKey,
    ) -> Result<Option<(crate::LaunchReceipt, bool)>, &'static str> {
        self.check_epoch(&key.epoch)?;
        let run_id = key.run_id()?;
        let registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        if let Some((state, _)) = registry.retired.get(key) {
            return Ok(Some((
                crate::LaunchReceipt {
                    run_digest: digest(&("guard-swarm-run/v1", &self.epoch, &run_id))?,
                    state: *state,
                },
                false,
            )));
        }
        let Some(agent) = replay(&registry, &key.request_id, &key.fingerprint, true)? else {
            return Ok(None);
        };
        if agent.id != run_id {
            return Err("swarm_request_conflict");
        }
        let active = registry
            .runs
            .get(&run_id)
            .ok_or("swarm_unknown_run")?
            .active;
        Ok(Some((
            crate::LaunchReceipt {
                run_digest: digest(&("guard-swarm-run/v1", &self.epoch, &agent.id))?,
                state: agent.state,
            },
            active,
        )))
    }
}

impl Launch {
    pub fn bounded_plan_receipt_key(&self, limits: RunLimits) -> Result<LaunchKey, &'static str> {
        if self.harness != "claude-code" || self.blocked.is_some() {
            return Err("swarm_plan_unsupported");
        }
        let mut key = self.bounded_receipt_key(limits)?;
        key.fingerprint = digest(&("guard-swarm-plan-tools-disabled/v1", self, limits))?;
        Ok(key)
    }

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
