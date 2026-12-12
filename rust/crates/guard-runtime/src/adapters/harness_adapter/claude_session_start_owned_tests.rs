use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use super::*;
use crate::claude_session_start_live::tests::{live_home, serve, Reply, CURRENT_HEALTH};

fn refresh_legacy(frozen: bool, bridge: bool, replaced: bool) {
    let install = tempfile::tempdir().unwrap();
    let root = install.path().canonicalize().unwrap();
    let executable = root.join(if frozen { "hol-guard-core" } else { "python3" });
    let runtime = root.join("hol-guard-runtime");
    let digest = |bytes| hex::encode(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
    let make_executable = |path: &Path, bytes: &[u8]| {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    make_executable(&executable, b"fixture frozen core");
    make_executable(&runtime, b"fixture runtime");
    let package = root.join("codex_plugin_scanner");
    fs::create_dir(&package).unwrap();
    fs::write(package.join("__init__.py"), "# source fixture\n").unwrap();
    let version = crate::PACKAGE_VERSION;
    let source = if frozen { &executable } else { &root };
    let fingerprint = if frozen {
        digest(b"fixture frozen core")
    } else {
        crate::runtime_fingerprint::installed_fingerprint(root.to_str().unwrap(), version, None)
            .unwrap()
    };
    let label = format!("claude-owned-{frozen}-{bridge}-{replaced}");
    let (guard, listener, state) = live_home(&label, |state| {
        state.insert("executable".into(), json!(executable));
        state.insert("source_root".into(), json!(source));
        state.insert("runtime_fingerprint".into(), json!(fingerprint));
    });
    let home = guard.scratch("claude home");
    let workspace = guard.scratch("project home");
    let request = json!({
        "argv": [guard.home, home, workspace],
        "context": {
            "guard_home": guard.home, "home": home, "user_home": home, "workspace": workspace,
            "caller": {
                "executable": executable, "executable_resolved": executable,
                "frozen": frozen, "launcher": executable, "frozen_launcher": executable,
                "launcher_prune_safe": true, "launcher_runnable": true,
                "package_root": root, "version": version,
                "native_runtime": {
                    "path": runtime, "size": b"fixture runtime".len(), "sha256": digest(b"fixture runtime"),
                    "features": ["claude-hook-bridge-v1", "claude-session-start-v1"],
                },
            },
        },
    });
    let args = request.as_object().unwrap();
    let ctx = Ctx::parse(args.get("context")).unwrap();
    let contract = contract().unwrap();
    let legacy = claude_argv::python_session_start_argv(&ctx, &contract).unwrap();
    let old = if bridge {
        vec![
            root.join("old-runtime").to_str().unwrap().to_owned(),
            "claude-hook-bridge".into(),
            "session-start".into(),
            contract.session_start_hook_marker.clone(),
            json!({
                "fallback_command": legacy, "home": home, "home_dir": home,
                "runtime_build": "older-build", "daemon_hook_command": ["old-daemon"],
                "bridge_config": {"state_path": guard.state_path},
            })
            .to_string(),
        ]
    } else {
        legacy
    };
    let user = json!({"hooks":[{"type":"command","command":"example-user-hook"}]});
    let mut sessions = vec![user.clone()];
    sessions.extend(contract.session_start_matchers.iter().map(|matcher| json!({
        "matcher": matcher,
        "hooks": [{"type": "command", "command": old[0], "args": old[1..], "timeout": contract.session_start_timeout_seconds}],
    })));
    let settings = home.join(&contract.settings_path);
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(
        &settings,
        json!({"hooks":{"SessionStart":sessions}}).to_string(),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    if frozen && bridge {
        let mut untrusted = state.clone();
        untrusted.insert("runtime_fingerprint".into(), json!("0".repeat(64)));
        assert!(launch_context(&guard.home, frozen, args, &untrusted, deadline).is_none());
    }
    let ctx = launch_context(&guard.home, frozen, args, &state, deadline).unwrap();
    let prepared = Prepared::new(ctx, frozen, args).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let user_only = json!({"hooks":{"SessionStart":[user]}}).to_string();
    let health = Reply::Health(
        200,
        CURRENT_HEALTH,
        replaced.then(|| (settings.clone(), user_only.clone())),
    );
    let server = serve(listener, state, vec![Reply::Challenge, health]);
    let output = prepared.publish(&url, deadline);
    assert_eq!(
        server.join().unwrap(),
        ["/v1/daemon/identity-challenge", "/healthz"]
    );
    let after = fs::read_to_string(&settings).unwrap();
    if replaced {
        assert!(output.is_none());
        assert_eq!(after, user_only);
    } else {
        assert_eq!(
            output,
            Some(claude::session_start_output(
                &contract.session_start_context
            ))
        );
        let installed: Value = serde_json::from_str(&after).unwrap();
        assert_eq!(installed["hooks"]["SessionStart"][0], user);
        assert!(after.contains(&crate::claude_session_start::runtime_build()));
        assert!(!after.contains("older-build"));
    }
}

#[test]
fn claude_session_start_owned_refreshes_saved_source_argv() {
    refresh_legacy(false, false, false);
}

#[test]
fn claude_session_start_owned_refreshes_saved_frozen_argv() {
    refresh_legacy(true, false, false);
}

#[test]
fn claude_session_start_owned_rebinds_an_older_native_wrapper() {
    refresh_legacy(true, true, false);
}

#[test]
fn claude_session_start_owned_refuses_a_binding_removed_after_preflight() {
    refresh_legacy(false, true, true);
}
