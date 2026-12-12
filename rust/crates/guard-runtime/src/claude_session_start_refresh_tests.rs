use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::claude_session_start_contract::settings_current;
use crate::claude_session_start_live::tests::{live_home, serve, Reply, CURRENT_HEALTH};

#[derive(Clone, Copy)]
enum Replacement {
    None,
    Settings,
    Core,
}

fn live_drift(replacement: Replacement, frozen: bool) {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/claude_session_start/settings-current.v1.json"
    ))
    .unwrap();
    let source = tempfile::tempdir().unwrap();
    let source_root = source.path().canonicalize().unwrap();
    let package = source_root.join("codex_plugin_scanner");
    fs::create_dir(&package).unwrap();
    fs::write(package.join("__init__.py"), "# source install fixture\n").unwrap();
    let root = source_root.to_str().unwrap();
    let executable = source_root.join(if frozen { "hol-guard-core" } else { "python3" });
    let version = crate::PACKAGE_VERSION;
    let (daemon_root, fingerprint) = if frozen {
        let bytes = b"fixture frozen core";
        fs::write(&executable, bytes).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        (
            executable.to_str().unwrap(),
            hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()),
        )
    } else {
        (
            root,
            crate::runtime_fingerprint::installed_fingerprint(root, version, None).unwrap(),
        )
    };
    let label = match replacement {
        Replacement::None if frozen => "session-start-frozen-refresh",
        Replacement::None => "session-start-source-refresh",
        Replacement::Settings => "session-start-replaced-settings",
        Replacement::Core => "session-start-replaced-core",
    };
    let (guard, listener, state) = live_home(label, |state| {
        state.insert("executable".into(), json!(executable));
        state.insert("source_root".into(), json!(daemon_root));
        state.insert("runtime_fingerprint".into(), json!(fingerprint));
    });
    let url = format!("http://{}", listener.local_addr().unwrap());
    let home = guard.scratch("claude home");
    let path = home.join(".claude/settings.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let contract = contract().unwrap();
    let runtime = std::env::current_exe()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let mut bridge_config = fixture["bridge_config"].clone();
    bridge_config["state_path"] = json!(guard.state_path);
    let config = json!({
        "fallback_command": ["/bin/sh", "-c", "exit 7"],
        "home": home,
        "home_dir": home,
        "runtime_build": runtime_build(),
        "daemon_hook_command": [runtime, "claude-hook-bridge", contract.daemon_hook_marker],
        "bridge_config": bridge_config,
        "refresh_identity": {
            "executable": executable,
            "package_root": root,
            "version": version,
            "frozen": frozen,
        },
    })
    .to_string();
    let user_handler = json!({"type": "command", "command": "example-user-hook"});
    let mut settings = fixture["settings"].clone();
    let mut sessions = vec![json!({"hooks": [user_handler]})];
    sessions.extend(contract.session_start_matchers.iter().map(|matcher| json!({
        "matcher": matcher,
        "hooks": [{
            "type": "command", "command": runtime,
            "args": ["claude-hook-bridge", "session-start", contract.session_start_hook_marker, config],
            "timeout": contract.session_start_timeout_seconds,
        }],
    })));
    settings["hooks"][&contract.session_start_event] = json!(sessions);
    let settings_bytes = serde_json::to_vec(&settings).unwrap();
    fs::write(&path, &settings_bytes).unwrap();
    let replaced = json!({"hooks": {"SessionStart": [{"hooks": [user_handler]}]}}).to_string();
    let health = match replacement {
        Replacement::None => Reply::Health(200, CURRENT_HEALTH, None),
        Replacement::Settings => {
            Reply::Health(200, CURRENT_HEALTH, Some((path.clone(), replaced.clone())))
        }
        Replacement::Core => {
            let next = source_root.join("next-core");
            fs::write(&next, b"updated frozen core").unwrap();
            fs::set_permissions(&next, fs::Permissions::from_mode(0o755)).unwrap();
            Reply::HealthAfterReplacement {
                source: next,
                destination: executable.clone(),
            }
        }
    };
    let daemon = serve(listener, state, vec![Reply::Challenge, health]);

    let output = run(
        &config,
        &SessionEnvironment { home: Some(home) },
        Instant::now() + Duration::from_secs(5),
    );
    assert_eq!(
        daemon.join().unwrap(),
        ["/v1/daemon/identity-challenge", "/healthz"]
    );
    match replacement {
        Replacement::Settings => {
            assert_eq!(output, None);
            assert_eq!(fs::read_to_string(path).unwrap(), replaced);
        }
        Replacement::Core => {
            assert_eq!(output, None);
            assert_eq!(fs::read(path).unwrap(), settings_bytes);
        }
        Replacement::None => {
            assert_eq!(
                output,
                Some(Ok(context_output(
                    &contract.session_start_event,
                    &contract.session_start_context
                )))
            );
            let installed = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            let config = parse_config(&config).unwrap();
            assert!(settings_current(
                &contract,
                &installed,
                &config.daemon_hook,
                &url
            ));
            assert_eq!(
                installed["hooks"][&contract.session_start_event][0]["hooks"][0],
                user_handler
            );
        }
    }
}

#[test]
fn authenticated_live_drift_refreshes_the_owned_session() {
    live_drift(Replacement::None, false);
}

#[test]
fn authenticated_frozen_daemon_refreshes_the_owned_session() {
    live_drift(Replacement::None, true);
}

#[test]
fn authenticated_live_drift_preserves_a_replaced_session_binding() {
    live_drift(Replacement::Settings, false);
}

#[test]
fn authenticated_frozen_refresh_refuses_core_replaced_before_publication() {
    live_drift(Replacement::Core, true);
}
