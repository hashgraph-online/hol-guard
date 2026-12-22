use crate::{
    discover, installed_adapters, now_ms, Action, Agent, AgentOrigin, AgentState, Controls, Event,
    Launch, Snapshot, MAX_RUNS, SCHEMA,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(crate) use crate::run::Run;

#[derive(Default)]
pub(crate) struct Registry {
    pub runs: BTreeMap<String, Run>,
    // Receipts never expire within an epoch, preventing uncertain retries from
    // running twice. A new resident epoch rejects previous mutations.
    receipts: BTreeMap<String, (String, String)>,
    // At most one compact terminal record per bounded admission in this epoch.
    retired: BTreeMap<LaunchKey, (AgentState, Option<String>)>,
    pub shutdown: bool,
}

pub struct Service {
    epoch: String,
    cli_path: Mutex<std::ffi::OsString>,
    inventory: Mutex<Option<(Instant, Snapshot)>>,
    pub(crate) registry: Arc<Mutex<Registry>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    #[cfg(test)]
    pub(crate) test_executable: Option<PathBuf>,
}

impl Default for Service {
    fn default() -> Self {
        let mut bytes = [0u8; 16];
        let epoch = if getrandom::fill(&mut bytes).is_ok() {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        } else {
            String::new()
        };
        Self {
            epoch,
            cli_path: Mutex::new(std::env::var_os("PATH").unwrap_or_default()),
            inventory: Mutex::new(None),
            registry: Arc::new(Mutex::new(Registry::default())),
            workers: Mutex::new(Vec::new()),
            #[cfg(test)]
            test_executable: None,
        }
    }
}

impl Service {
    /// Stop owned runs even if another request still holds the service alive.
    /// Joining under the worker lock also covers launches already in flight.
    pub fn shutdown(&self) {
        self.registry
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .shutdown = true;
        let mut workers = self
            .workers
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for worker in workers.drain(..) {
            let _ = worker.join();
        }
    }

    /// The daemon provides its own launch PATH as metadata, never a browser
    /// field. The resident keeps its restricted environment; only owned CLI
    /// children receive the validated absolute search directories.
    pub fn configure_cli_path(&self, path: &str) -> Result<(), &'static str> {
        if path.len() > 16_384 || path.contains('\0') {
            return Err("swarm_cli_path_invalid");
        }
        let value = std::env::join_paths(std::env::split_paths(path).filter(|p| p.is_absolute()))
            .map_err(|_| "swarm_cli_path_invalid")?;
        let changed = {
            let mut current = self.cli_path.lock().map_err(|_| "swarm_unavailable")?;
            if *current == value {
                false
            } else {
                *current = value;
                true
            }
        };
        if changed {
            *self.inventory.lock().map_err(|_| "swarm_unavailable")? = None;
        }
        Ok(())
    }

    /// Owned work keeps the resident alive even when its dashboard is closed.
    pub fn has_active_runs(&self) -> bool {
        self.registry
            .lock()
            .is_ok_and(|registry| registry.runs.values().any(|run| run.active))
    }

    pub fn snapshot(&self) -> Result<Snapshot, &'static str> {
        if self.epoch.is_empty() {
            return Err("swarm_unavailable");
        }
        let mut inventory = self.inventory.lock().map_err(|_| "swarm_unavailable")?;
        if inventory
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(1))
        {
            // Copy PATH so a slow PATH folder cannot hold up stop and
            // interrupt, which take this lock before they run.
            let cli_path = self.cli_path().map_err(|_| "swarm_unavailable")?;
            let observed_at_ms = now_ms();
            let (agents, discovery) = discover(observed_at_ms);
            *inventory = Some((
                Instant::now(),
                Snapshot {
                    schema: SCHEMA.into(),
                    epoch: self.epoch.clone(),
                    observed_at_ms,
                    discovery,
                    agents,
                    adapters: installed_adapters(&cli_path),
                },
            ));
        }
        let mut snapshot = inventory.as_ref().ok_or("swarm_unavailable")?.1.clone();
        let registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        snapshot.agents.retain(|observed| {
            !registry.runs.values().any(|run| {
                run.active
                    && observed.harness == run.agent.harness
                    && run.agent.pid.is_some_and(|pid| {
                        observed.pid == Some(pid) || observed.parent_pid == Some(pid)
                    })
            })
        });
        snapshot
            .agents
            .extend(registry.runs.values().map(|r| r.agent.clone()));
        snapshot.observed_at_ms = now_ms();
        Ok(snapshot)
    }

    pub fn launch(&self, request: Launch) -> Result<Agent, &'static str> {
        self.launch_with_fallback(request, |_| None)
    }

    /// The host may resolve a fixed installer location when Desktop has a minimal PATH.
    /// No additional directory is inherited by the child or later requests.
    pub fn launch_with_fallback(
        &self,
        request: Launch,
        fallback: impl FnOnce(&str) -> Option<PathBuf>,
    ) -> Result<Agent, &'static str> {
        self.launch_inner(request, None, false, fallback)
    }

    fn launch_inner(
        &self,
        request: Launch,
        limits: Option<RunLimits>,
        planning: bool,
        fallback: impl FnOnce(&str) -> Option<PathBuf>,
    ) -> Result<Agent, &'static str> {
        let key = match limits {
            Some(value) if planning => request.bounded_plan_receipt_key(value)?,
            Some(value) => request.bounded_receipt_key(value)?,
            None if planning => return Err("swarm_plan_unsupported"),
            None => request.receipt_key()?,
        };
        self.check_epoch(&request.epoch)?;
        let admit = |registry: &Registry| -> Result<Option<Agent>, &'static str> {
            if let Some(agent) = replay(registry, &request.request_id, &key.fingerprint, false)? {
                return Ok(Some(agent));
            }
            if registry.runs.values().filter(|r| r.active).count() >= MAX_RUNS {
                return Err("swarm_run_limit");
            }
            Ok(None)
        };
        if let Some(agent) = admit(&*self.registry.lock().map_err(|_| "swarm_unavailable")?)? {
            return Ok(agent);
        }
        let cutoff = limits.map(|limits| limits.cutoff(planning)).transpose()?;
        // Disk lookups run without the registry lock: a slow PATH folder or
        // network workspace must not hold up stop, interrupt or shutdown
        // for runs already going.
        let cli_path = self.cli_path().map_err(|_| "swarm_unavailable")?;
        let executable = self
            .executable(&request.harness, &cli_path)
            .or_else(|| fallback(&request.harness))
            .ok_or("swarm_cli_missing")?;
        let workspace = canonical_workspace(PathBuf::from(&request.workspace))?;
        if !workspace.is_dir() {
            return Err("swarm_workspace_invalid");
        }
        // Rules name the resolved folder, so check it too: a clean link can
        // point at a folder whose real path has rule syntax.
        let blocks = request.blocked.as_ref().and_then(Option::as_ref);
        if blocks.is_some_and(|paths| !paths.is_empty())
            && workspace
                .to_string_lossy()
                .contains(crate::model::RULE_SYNTAX)
        {
            return Err("swarm_launch_invalid");
        }
        let mut registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        // Check again: the same request, a shutdown or other launches may
        // have landed while the lock was free.
        if let Some(agent) = admit(&registry)? {
            return Ok(agent);
        }
        if cutoff.is_some_and(Cutoff::expired) {
            return Err("swarm_work_expired");
        }
        if registry.runs.len() >= 64 {
            let old = registry
                .runs
                .iter()
                .filter(|(_, r)| !r.active)
                .min_by_key(|(_, r)| r.agent.updated_at_ms)
                .map(|(id, _)| id.clone());
            if let Some(id) = old {
                registry.evict_inactive(&id)?;
            } else {
                return Err("swarm_run_limit");
            }
        }
        let id = key.run_id()?;
        let now = now_ms();
        let agent = Agent {
            id: id.clone(),
            harness: request.harness.clone(),
            label: if request.harness == "codex" {
                "Codex"
            } else {
                "Claude Code"
            }
            .into(),
            origin: AgentOrigin::Managed,
            state: AgentState::Starting,
            workspace: Some(workspace.to_string_lossy().into()),
            task: Some(crate::model::clipped(&request.task, 2048)),
            model: request.model.flatten(),
            pid: None,
            started_at_ms: now,
            updated_at_ms: now,
            controls: Controls::default(),
            revision: 1,
            queued: 0,
            context_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            blocked: request.blocked.clone().flatten().unwrap_or_default(),
            parent_pid: None,
            detail: "Starting a task with the CLI's existing configuration and permissions.".into(),
            activity: None,
        };
        let mut run = Run {
            bounded_key: cutoff.map(|_| key.clone()),
            cutoff,
            agent,
            executable,
            cli_path,
            session: None,
            pending: VecDeque::from([request.task]),
            events: VecDeque::new(),
            sequence: 0,
            active: true,
            cancel: 0,
        };
        run.event("lifecycle", "Task accepted. Starting the CLI.");
        run.controls();
        let agent = run.agent.clone();
        registry.runs.insert(id.clone(), run);
        registry
            .receipts
            .insert(request.request_id, (key.fingerprint, id.clone()));
        drop(registry);
        self.start_worker(id)?;
        Ok(agent)
    }

    pub fn action(&self, request: Action) -> Result<Agent, &'static str> {
        request.validate()?;
        self.check_epoch(&request.epoch)?;
        let fingerprint = digest(&request)?;
        let mut registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
        let control_action = matches!(request.action.as_str(), "interrupt" | "stop");
        if let Some(agent) = replay(&registry, &request.request_id, &fingerprint, control_action)? {
            return Ok(agent);
        }
        let at_capacity = registry.runs.values().filter(|r| r.active).count() >= MAX_RUNS;
        let run = registry
            .runs
            .get_mut(&request.run_id)
            .ok_or("swarm_unknown_run")?;
        if run.agent.revision != request.expected_revision {
            return Err("swarm_stale");
        }
        let mut start = false;
        match request.action.as_str() {
            "message" if run.agent.controls.message => {
                if !run.active && at_capacity {
                    return Err("swarm_run_limit");
                }
                run.pending
                    .push_back(request.text.flatten().ok_or("swarm_action_invalid")?);
                run.event(
                    "instruction",
                    if run.active {
                        "Instruction queued for the next turn."
                    } else {
                        "Follow-up accepted."
                    },
                );
                if !run.active {
                    run.active = true;
                    run.cancel = 0;
                    start = true;
                    run.agent.state = AgentState::Starting;
                }
            }
            "interrupt" if run.agent.controls.interrupt => run.request_control(true),
            "stop" if run.agent.controls.stop => run.request_control(false),
            _ => return Err("swarm_action_unavailable"),
        }
        run.agent.revision += 1;
        run.controls();
        let agent = run.agent.clone();
        registry
            .receipts
            .insert(request.request_id, (fingerprint, request.run_id.clone()));
        drop(registry);
        if start {
            self.start_worker(request.run_id)?;
        }
        Ok(agent)
    }

    pub fn events(&self, id: &str) -> Result<Vec<Event>, &'static str> {
        let mut events: Vec<Event> = {
            let registry = self.registry.lock().map_err(|_| "swarm_unavailable")?;
            registry
                .runs
                .get(id)
                .ok_or("swarm_unknown_run")?
                .events
                .iter()
                .cloned()
                .collect()
        };
        let sizes: Vec<usize> = events
            .iter()
            .map(|event| serde_json::to_vec(event).map_or(0, |bytes| bytes.len() + 1))
            .collect();
        let mut total = sizes.iter().sum::<usize>() + 2;
        let mut skip = 0;
        while total > 1_500_000 && skip < sizes.len() {
            total -= sizes[skip];
            skip += 1;
        }
        events.drain(..skip);
        Ok(events)
    }

    fn cli_path(&self) -> Result<std::ffi::OsString, ()> {
        self.cli_path
            .lock()
            .map(|path| path.clone())
            .map_err(|_| ())
    }

    fn check_epoch(&self, epoch: &str) -> Result<(), &'static str> {
        if self.epoch.is_empty() || epoch != self.epoch {
            Err("swarm_stale")
        } else {
            Ok(())
        }
    }

    fn executable(&self, harness: &str, cli_path: &std::ffi::OsStr) -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(path) = self.test_executable.as_ref() {
            return Some(path.clone());
        }
        crate::discovery::executable(harness, cli_path)
    }

    fn start_worker(&self, id: String) -> Result<(), &'static str> {
        let registry = self.registry.clone();
        let mut workers = self.workers.lock().map_err(|_| "swarm_unavailable")?;
        {
            let mut state = registry.lock().map_err(|_| "swarm_unavailable")?;
            if state.shutdown {
                if let Some(run) = state.runs.get_mut(&id) {
                    run.active = false;
                    run.pending.clear();
                    run.agent.state = AgentState::Stopped;
                    run.agent.revision += 1;
                    run.controls();
                }
                return Err("swarm_unavailable");
            }
        }
        let mut running = Vec::new();
        for worker in workers.drain(..) {
            if worker.is_finished() {
                let _ = worker.join();
            } else {
                running.push(worker);
            }
        }
        let task_id = id.clone();
        match std::thread::Builder::new()
            .name("guard-swarm".into())
            .spawn(move || crate::worker::run(registry, task_id))
        {
            Ok(worker) => running.push(worker),
            Err(_) => {
                if let Ok(mut registry) = self.registry.lock() {
                    if let Some(run) = registry.runs.get_mut(&id) {
                        run.active = false;
                        run.agent.state = AgentState::Failed;
                        run.pending.clear();
                        run.event("error", "Guard could not start the agent worker.");
                        run.controls();
                    }
                }
                *workers = running;
                return Err("swarm_worker_unavailable");
            }
        }
        *workers = running;
        Ok(())
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn digest(value: &impl serde::Serialize) -> Result<String, &'static str> {
    let bytes = serde_json::to_vec(value).map_err(|_| "swarm_request_invalid")?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn canonical_workspace(path: PathBuf) -> Result<PathBuf, &'static str> {
    let canonical = path.canonicalize().map_err(|_| "swarm_workspace_invalid")?;
    #[cfg(windows)]
    {
        let value = canonical.to_string_lossy();
        if let Some(rest) = value.strip_prefix(r"\\?\UNC\") {
            return Ok(PathBuf::from(format!(r"\\{rest}")));
        }
        if let Some(rest) = value.strip_prefix(r"\\?\") {
            return Ok(PathBuf::from(rest));
        }
    }
    Ok(canonical)
}

fn replay(
    registry: &Registry,
    id: &str,
    fingerprint: &str,
    allow_control_at_capacity: bool,
) -> Result<Option<Agent>, &'static str> {
    if let Some((previous, run_id)) = registry.receipts.get(id) {
        if previous != fingerprint {
            return Err("swarm_request_conflict");
        }
        return registry
            .runs
            .get(run_id)
            .map(|r| Some(r.agent.clone()))
            .ok_or("swarm_expired");
    }
    if registry.shutdown {
        return Err("swarm_unavailable");
    }
    if registry.receipts.len() >= 2048 && !allow_control_at_capacity {
        return Err("swarm_request_limit");
    }
    Ok(None)
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;

#[path = "launch_key.rs"]
mod launch_key;
pub(crate) use launch_key::Cutoff;
pub use launch_key::{LaunchKey, RunLimits};
