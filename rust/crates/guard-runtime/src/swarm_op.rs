//! Authenticated, Guard-home-bound resident endpoint for local agent discovery.
use crate::package_authority_op::request_digest_with_limit;
use crate::policy_store::PolicySnapshotStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Mutex;
#[cfg(test)]
#[path = "swarm_op_tests.rs"]
mod tests;

pub(crate) const FEATURE: &str = "swarm-v1";

#[cfg(all(unix, feature = "agent_network_mls"))]
pub(crate) fn cluster_launcher(app: &str) -> Option<std::path::PathBuf> {
    match app {
        "codex" => desktop_launcher(app),
        // This is a single, tool-free answer. Do not enable a general Swarm
        // launch or resolve a program through the project's PATH.
        #[cfg(target_os = "macos")]
        "omp" => {
            let home = nix::unistd::User::from_uid(nix::unistd::getuid())
                .ok()??
                .dir;
            [".bun/bin/omp", ".local/bin/omp"]
                .into_iter()
                .map(|path| home.join(path))
                .find_map(|path| {
                    let target = path.canonicalize().ok()?;
                    if !matches!(target.file_name()?.to_str()?, "omp" | "omp.js") {
                        return None;
                    }
                    crate::grok_executable_paths::security_error(&path, &target).ok()?;
                    if target.ends_with("omp.js") {
                        cluster_bun(&home)?;
                    }
                    Some(target)
                })
        }
        _ => None,
    }
}

#[cfg(all(unix, feature = "agent_network_mls"))]
pub(crate) fn cluster_bun(home: &std::path::Path) -> Option<std::path::PathBuf> {
    let path = home.join(".bun/bin/bun");
    let target = path.canonicalize().ok()?;
    crate::grok_executable_paths::security_error(&path, &target).ok()?;
    Some(target)
}

#[cfg(all(unix, feature = "agent_network_mls"))]
pub(crate) fn desktop_launcher(harness: &str) -> Option<std::path::PathBuf> {
    if !matches!(harness, "codex" | "claude-code") {
        return None;
    }
    let home = nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()??
        .dir;
    installed_launcher(&home, harness)
}

#[cfg(all(unix, feature = "agent_network_mls"))]
fn installed_launcher(home: &std::path::Path, harness: &str) -> Option<std::path::PathBuf> {
    let (binary, target) = match harness {
        "codex" => ("codex", ".codex/packages/standalone/releases"),
        "claude-code" => ("claude", ".local/share/claude/versions"),
        _ => return None,
    };
    let candidate = home.join(".local/bin").join(binary);
    let resolved = candidate.canonicalize().ok()?;
    if !home.is_absolute() || !(resolved == candidate || resolved.starts_with(home.join(target))) {
        return None;
    }
    crate::grok_executable_paths::security_error(&candidate, &resolved).ok()?;
    Some(resolved)
}

#[cfg(feature = "agent_network_mls")]
fn enrollment_ref(epoch: &str, agent: &guard_swarm::Agent) -> Option<String> {
    use guard_swarm::{AgentOrigin, AgentState};
    if epoch.is_empty()
        || agent.origin != AgentOrigin::Managed
        || !matches!(
            agent.state,
            AgentState::Running | AgentState::AwaitingInput | AgentState::NeedsAttention
        )
    {
        return None;
    }
    run_ref(epoch, agent).ok()
}

#[cfg(feature = "agent_network_mls")]
fn run_ref(epoch: &str, agent: &guard_swarm::Agent) -> Result<String, &'static str> {
    request_digest_with_limit(
        &(epoch, &agent.id, &agent.harness, agent.started_at_ms),
        1024,
    )
    .map_err(|_| "swarm_unavailable")
}

#[cfg(feature = "agent_network_mls")]
fn run_present(
    epoch: &str,
    agents: &[guard_swarm::Agent],
    reference: &str,
) -> Result<bool, &'static str> {
    if epoch.is_empty() {
        return Err("swarm_unavailable");
    }
    for agent in agents {
        if agent.origin == guard_swarm::AgentOrigin::Managed && run_ref(epoch, agent)? == reference
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[derive(Default)]
pub(crate) struct ResidentSwarm {
    service: guard_swarm::Service,
    checkpoint: Mutex<Checkpoint>,
}

impl ResidentSwarm {
    #[cfg(feature = "agent_network_mls")]
    pub(crate) fn network_executor(&self) -> &guard_swarm::Service {
        &self.service
    }

    pub(crate) fn shutdown(&self) {
        self.service.shutdown();
    }

    pub(crate) fn has_active_runs(&self) -> bool {
        self.service.has_active_runs()
    }
}

#[derive(Default)]
struct Checkpoint {
    initialized: bool,
    bytes: Vec<u8>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    schema: String,
    request_id: String,
    pub(crate) query: Query,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Query {
    pub(crate) guard_home: String,
    cli_path: String,
    pub(crate) input: Input,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Input {
    Snapshot {},
    #[cfg(feature = "agent_network_mls")]
    SyncNetworkWork {},
    #[cfg(feature = "agent_network_mls")]
    LaunchReceipt {
        key: guard_swarm::LaunchKey,
    },
    #[cfg(feature = "agent_network_mls")]
    EnrollmentTarget {
        agent_ref: String,
    },
    #[cfg(feature = "agent_network_mls")]
    RunPresence {
        agent_ref: String,
    },
    Launch {
        launch: guard_swarm::Launch,
    },
    Direct {
        request: guard_swarm::Action,
    },
    Events {
        run_id: String,
    },
}

pub(crate) fn evaluate(request: &Request, store: &PolicySnapshotStore) -> Result<Vec<u8>, String> {
    let digest =
        request_digest_with_limit(request, 32_768).map_err(|_| "native_swarm_request_too_large")?;
    let answer = (|| {
        if request.schema != "guard-swarm-request.v1" || !guard_swarm::valid_id(&request.request_id)
        {
            return Err("native_swarm_request_invalid".to_owned());
        }
        store.require_guard_home(&request.query.guard_home)?;
        let swarm = store.swarm();
        #[cfg(feature = "agent_network_mls")]
        if matches!(request.query.input, Input::SyncNetworkWork {}) {
            let home = std::path::Path::new(&request.query.guard_home);
            crate::agent_network_local::sync_work(home, &swarm.service).map_err(str::to_owned)?;
            return Ok(json!({"synchronized":true}));
        }
        #[cfg(feature = "agent_network_mls")]
        if let Input::LaunchReceipt { key } = &request.query.input {
            // Recovery reads only the live resident. It cannot reconfigure
            // the CLI search path, restore history, or start another worker.
            crate::agent_network_local::require_networks(std::path::Path::new(
                &request.query.guard_home,
            ))
            .map_err(|_| "swarm_network_disabled")?;
            return Ok(
                json!({"receipt":swarm.service.launch_receipt(key).map_err(str::to_owned)?}),
            );
        }
        if !request.query.cli_path.is_empty() {
            let _ = swarm.service.configure_cli_path(&request.query.cli_path);
        }
        let home = std::path::Path::new(&request.query.guard_home);
        let history_path = home.join("swarm-history.v1.json");
        {
            let mut checkpoint = swarm.checkpoint.lock().map_err(|_| "swarm_unavailable")?;
            if !checkpoint.initialized {
                // History is inert best-effort state; a bad file must not disable Swarm.
                if let Ok(Some(bytes)) = crate::policy_store::read_private_file(
                    &history_path,
                    524_288,
                    "swarm_history",
                    home,
                ) {
                    if let Ok(history) = serde_json::from_slice::<Vec<guard_swarm::Agent>>(&bytes) {
                        let _ = swarm.service.restore_history(history);
                        checkpoint.bytes = bytes;
                    }
                }
                checkpoint.initialized = true;
            }
        }
        let payload = match &request.query.input {
            #[cfg(feature = "agent_network_mls")]
            Input::LaunchReceipt { .. } | Input::SyncNetworkWork {} => {
                return Err("native_swarm_request_invalid".into())
            }
            Input::Snapshot {} => {
                let snapshot = swarm.service.snapshot().map_err(str::to_owned)?;
                #[cfg(feature = "agent_network_mls")]
                let enabled = crate::guard_config_load::agent_networks_enabled(home);
                #[cfg(all(unix, feature = "agent_network_mls"))]
                let snapshot = {
                    let mut snapshot = snapshot;
                    if enabled {
                        for adapter in &mut snapshot.adapters {
                            if !adapter.installed && desktop_launcher(&adapter.id).is_some() {
                                adapter.installed = true;
                                adapter.launch_supported = true;
                                adapter.detail =
                                    "Uses your installed app and its permissions.".into();
                            }
                        }
                    }
                    snapshot
                };
                let payload = json!({"snapshot": snapshot});
                #[cfg(feature = "agent_network_mls")]
                let mut payload = payload;
                #[cfg(feature = "agent_network_mls")]
                if enabled {
                    for (i, agent) in snapshot.agents.iter().enumerate() {
                        if let Some(reference) = enrollment_ref(&snapshot.epoch, agent) {
                            payload["snapshot"]["agents"][i]["agent_ref"] = json!(reference);
                        }
                    }
                }
                payload
            }
            #[cfg(feature = "agent_network_mls")]
            Input::RunPresence { agent_ref } => {
                crate::agent_network_local::require_networks(home)
                    .map_err(|_| "swarm_network_disabled")?;
                let snapshot = swarm.service.snapshot().map_err(str::to_owned)?;
                json!({"present":run_present(&snapshot.epoch, &snapshot.agents, agent_ref)?})
            }
            #[cfg(feature = "agent_network_mls")]
            Input::EnrollmentTarget { agent_ref } => {
                if !crate::guard_config_load::network_alpha_eligible()
                    || !crate::guard_config_load::agent_networks_enabled(home)
                {
                    return Err("swarm_unavailable".to_owned());
                }
                let snapshot = swarm.service.snapshot().map_err(str::to_owned)?;
                let agent = snapshot
                    .agents
                    .iter()
                    .find(|agent| {
                        enrollment_ref(&snapshot.epoch, agent).as_ref() == Some(agent_ref)
                    })
                    .ok_or("swarm_unknown_run")?;
                json!({"id":agent.id,"harness":agent.harness,"started":agent.started_at_ms})
            }
            Input::Launch { launch } => {
                #[cfg(all(unix, feature = "agent_network_mls"))]
                let result = swarm
                    .service
                    .launch_with_fallback(launch.clone(), |harness| {
                        crate::guard_config_load::agent_networks_enabled(home)
                            .then(|| desktop_launcher(harness))
                            .flatten()
                    });
                #[cfg(not(all(unix, feature = "agent_network_mls")))]
                let result = swarm.service.launch(launch.clone());
                json!({"agent": result.map_err(str::to_owned)?})
            }
            Input::Direct { request } => {
                json!({"agent": swarm.service.action(request.clone()).map_err(str::to_owned)?})
            }
            Input::Events { run_id } => {
                json!({"events": swarm.service.events(run_id).map_err(str::to_owned)?})
            }
        };
        {
            let mut checkpoint = swarm.checkpoint.lock().map_err(|_| "swarm_unavailable")?;
            if let Ok(history) = swarm.service.history() {
                if let Ok(bytes) = serde_json::to_vec(&history) {
                    if !history.is_empty()
                        && bytes != checkpoint.bytes
                        && crate::policy_store::persist_private_bytes(
                            &history_path,
                            &bytes,
                            524_288,
                            "swarm_history",
                            home,
                        )
                        .is_ok()
                    {
                        checkpoint.bytes = bytes;
                    }
                }
            }
        }
        Ok(payload)
    })();
    let (status, code, payload) = match answer {
        Ok(payload) => ("ok", "ok".to_owned(), payload),
        Err(code) => ("error", code, serde_json::Value::Null),
    };
    crate::encode_response(
        &json!({"schema":"guard-swarm-result.v1", "request_id":request.request_id,
        "request_sha256":digest, "status":status, "code":code, "payload":payload}),
    )
}
