//! Bind native SessionStart repair to the current runtime and the install
//! whose daemon can authenticate itself before any settings write.

use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use serde::Deserialize;

use super::{context_output, home_matches, parse_config, runtime_build, SessionEnvironment};
use crate::claude_session_start_contract::{bridge_config_text, contract};
use crate::claude_session_start_live::{verified_installed_daemon, InstalledDaemon};
use crate::harness_adapter::{LiveRefresh, RefreshResult};

#[cfg(all(test, unix))]
#[path = "claude_session_start_refresh_tests.rs"]
mod tests;

#[derive(Deserialize)]
struct RefreshEnvelope {
    refresh_identity: RefreshIdentity,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefreshIdentity {
    executable: String,
    package_root: String,
    version: String,
    #[serde(default)]
    frozen: bool,
}

fn bounded_daemon(
    state_path: &Path,
    identity: &RefreshIdentity,
    deadline: Instant,
) -> Option<InstalledDaemon> {
    if Instant::now() >= deadline {
        return None;
    }
    let state_path = state_path.to_path_buf();
    let identity = identity.clone();
    let (send, receive) = mpsc::sync_channel(1);
    // Installed-tree verification is read-only but can be slow on a cold
    // filesystem. Leave the fallback's share of the hook timeout intact.
    thread::Builder::new()
        .name("claude-refresh-daemon".to_owned())
        .spawn(move || {
            let _ = send.send(verified_installed_daemon(
                &state_path,
                &identity.executable,
                &identity.package_root,
                &identity.version,
                identity.frozen,
                deadline,
            ));
        })
        .ok()?;
    receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
        .flatten()
}

pub(super) fn run(
    config_text: &str,
    environment: &SessionEnvironment,
    deadline: Instant,
) -> Option<Result<String, ()>> {
    let config = parse_config(config_text)?;
    if Instant::now() >= deadline
        || config.runtime_build != runtime_build()
        || !home_matches(&config, environment.home.as_deref())
    {
        return None;
    }
    let RefreshEnvelope { refresh_identity } = serde_json::from_str(config_text).ok()?;
    let contract = contract().ok()?;
    let [runtime, command, marker] = config.daemon_hook.command.as_slice() else {
        return None;
    };
    let runtime_path = Path::new(runtime);
    if command != "claude-hook-bridge"
        || marker != &contract.daemon_hook_marker
        || !runtime_path.is_absolute()
        || fs::canonicalize(runtime_path).ok()?
            != fs::canonicalize(std::env::current_exe().ok()?).ok()?
    {
        return None;
    }
    let state_path = Path::new(
        config
            .daemon_hook
            .bridge_config
            .get("state_path")?
            .as_str()?,
    );
    if !state_path.is_absolute() || state_path.file_name()?.to_str()? != "daemon-state.json" {
        return None;
    }
    let daemon = bounded_daemon(state_path, &refresh_identity, deadline)?;
    let session_argv = [
        runtime.clone(),
        command.clone(),
        "session-start".to_owned(),
        contract.session_start_hook_marker.clone(),
        config_text.to_owned(),
    ];
    let mut daemon_argv = config.daemon_hook.command.clone();
    daemon_argv.push(bridge_config_text(
        &contract,
        &config.daemon_hook,
        &daemon.url,
    )?);
    let home = fs::canonicalize(&config.home_dir).ok()?;
    let package_root = if refresh_identity.frozen {
        Path::new(&refresh_identity.executable).parent()?.to_str()?
    } else {
        &refresh_identity.package_root
    };
    match (LiveRefresh {
        home: &home,
        state_path,
        package_root,
        contract: &contract,
        session_argv: &session_argv,
        previous_fallback: None,
        daemon_argv: &daemon_argv,
        daemon: &daemon,
        deadline,
    })
    .run()
    {
        RefreshResult::Refreshed => Some(Ok(context_output(
            &contract.session_start_event,
            &contract.session_start_context,
        ))),
        RefreshResult::Failed => Some(Err(())),
        RefreshResult::Fallback => None,
    }
}
