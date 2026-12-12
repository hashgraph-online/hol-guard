use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::claude_session_start_contract::settings_current;
use crate::claude_session_start_live::tests::{live_home, serve, Reply, CURRENT_HEALTH};

fn live_drift(replace_settings: bool, frozen: bool) {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/claude_session_start/settings-current.v1.json"
    ))
    .unwrap();
    let source = tempfile::tempdir().unwrap();
    let package = source.path().join("codex_plugin_scanner");
    fs::create_dir(&package).unwrap();
    fs::write(package.join("__init__.py"), "# source install fixture\n").unwrap();
    let root = source.path().to_str().unwrap();
    let executable = source
        .path()
        .join(if frozen { "hol-guard-core" } else { "python3" });
    let version = crate::PACKAGE_VERSION;
    let (daemon_root, fingerprint) = if frozen {
        let bytes = b"fixture frozen core";
        fs::write(&executable, bytes).unwrap();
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
    let (guard, listener, state) = live_home("session-start-owned-refresh", |state| {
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
    fs::write(&path, serde_json::to_vec(&settings).unwrap()).unwrap();
    let replaced = json!({"hooks": {"SessionStart": [{"hooks": [user_handler]}]}}).to_string();
    let daemon = serve(
        listener,
        state,
        vec![
            Reply::Challenge,
            Reply::Health(
                200,
                CURRENT_HEALTH,
                replace_settings.then(|| (path.clone(), replaced.clone())),
            ),
        ],
    );

    let output = run(
        &config,
        &SessionEnvironment { home: Some(home) },
        Instant::now() + Duration::from_secs(5),
    );
    assert_eq!(
        daemon.join().unwrap(),
        ["/v1/daemon/identity-challenge", "/healthz"]
    );
    if replace_settings {
        assert_eq!(output, None);
        assert_eq!(fs::read_to_string(path).unwrap(), replaced);
    } else {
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

#[test]
fn authenticated_live_drift_refreshes_the_owned_session() {
    live_drift(false, false);
}

#[test]
fn authenticated_frozen_daemon_refreshes_the_owned_session() {
    live_drift(false, true);
}

#[test]
fn authenticated_live_drift_preserves_a_replaced_session_binding() {
    live_drift(true, false);
}
