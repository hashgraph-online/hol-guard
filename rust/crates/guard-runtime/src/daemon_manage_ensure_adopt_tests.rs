//! Adopting a daemon that already published its own state.
//!
//! A starter that found no live daemon waits on the start lock, and by the
//! time it holds the lock another starter's daemon may be serving. Adoption
//! must then leave that daemon's state alone: rewriting it from this caller's
//! launch configuration stamps the daemon with the caller's runtime identity.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Map, Value};

use super::super::host::Caller;
use super::super::retire::Deadline;
use super::{publish_adopted, Context, Ensure, COMPATIBILITY_VERSION};
use crate::daemon_policy_authority::load_authenticated_daemon_identity;

const PORT: u16 = 45_731;

fn private_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("guard home");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(home.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private home");
    }
    home
}

fn caller(home: &Path) -> Caller {
    Caller {
        guard_home: home.to_path_buf(),
        implicit_home: "/nonexistent-implicit-home/.hol-guard".into(),
        own_pid: i64::from(std::process::id()),
        parent_pid: 0,
        frozen_runtime: false,
        frozen_parent_trusted: false,
        executable_name: None,
    }
}

fn launch(home: &Path, fingerprint: &str) -> Map<String, Value> {
    json!({
        "schema": "guard-daemon-serve-launch.v1",
        "guard_home": home.to_str().expect("utf-8 home"),
        "port": PORT,
        "store_path": home.join("guard.db").to_str().expect("utf-8 store"),
        "source": "test",
        "busy_timeout_ms": 1000,
        "cli_command": ["hol-guard"],
        "state": {
            "compatibility_version": COMPATIBILITY_VERSION,
            "package_version": "3.60.0",
            "source_root": "/nonexistent-source-root",
            "runtime_fingerprint": fingerprint,
        },
    })
    .as_object()
    .expect("object")
    .clone()
}

/// Adopts `pid` on `PORT` as a caller whose runtime fingerprint is `fingerprint`.
fn adopt_as(home: &Path, fingerprint: &str, pid: u32) -> Option<bool> {
    let caller = caller(home);
    let launch = launch(home, fingerprint);
    let env = BTreeMap::new();
    let request = Ensure {
        launch: &launch,
        serve_executable: None,
        executable: None,
        home_dir: None,
        launch_cwd: None,
        preferred_port: None,
        background_maintenance: false,
        allow_windows_job_breakaway: false,
        start_lock_held: true,
        launcher_env: &env,
        env_port: None,
    };
    let current = launch["state"].as_object().expect("state").clone();
    let context = Context {
        caller: &caller,
        request: &request,
        deadline: Deadline(None),
        current,
    };
    publish_adopted(&context, PORT, pid)
}

fn published(home: &Path) -> Map<String, Value> {
    load_authenticated_daemon_identity(home)
        .expect("authenticated daemon state")
        .0
}

#[test]
fn an_older_starter_keeps_the_identity_a_serving_daemon_published() {
    let home = private_home();
    let pid = std::process::id();
    assert_eq!(adopt_as(home.path(), "current-runtime", pid), Some(true));
    let before = published(home.path());

    assert_eq!(adopt_as(home.path(), "older-runtime", pid), Some(true));

    let after = published(home.path());
    assert_eq!(after["runtime_fingerprint"], "current-runtime");
    assert_eq!(after["state_id"], before["state_id"]);
}

#[test]
fn a_daemon_the_state_does_not_name_is_published_again() {
    let home = private_home();
    let pid = std::process::id();
    assert_eq!(adopt_as(home.path(), "current-runtime", pid), Some(true));

    assert_eq!(
        adopt_as(home.path(), "current-runtime", pid + 1),
        Some(true)
    );

    let after = published(home.path());
    assert_eq!(after["pid"], pid + 1);
    assert_eq!(after["port"], PORT);
}

#[test]
fn a_home_without_state_publishes_the_adopted_daemon() {
    let home = private_home();
    let pid = std::process::id();

    assert_eq!(adopt_as(home.path(), "older-runtime", pid), Some(true));

    let after = published(home.path());
    assert_eq!(after["pid"], pid);
    assert_eq!(after["runtime_fingerprint"], "older-runtime");
}

#[cfg(unix)]
fn selected_compatible_peer(under_lock: bool) {
    use std::time::{Duration, Instant};

    use super::{ensure_for_claude, locked, start_lock, Selection, START_LOCK_FILE};
    use crate::claude_session_start_live::tests::{live_home, serve, Reply, CURRENT_HEALTH};

    let label = format!("claude-ensure-compatible-peer-{under_lock}");
    let (home, listener, daemon) = live_home(&label, |state| {
        state.insert("source_root".into(), json!("/other-install"));
        state.insert("executable".into(), json!("/other-install/guard"));
        state.insert("runtime_fingerprint".into(), json!("peer-runtime"));
    });
    let caller = caller(&home.home);
    let mut launch = launch(&home.home, "current-runtime");
    launch.get_mut("state").unwrap()["package_version"] = json!(crate::PACKAGE_VERSION);
    let env = BTreeMap::new();
    let request = Ensure {
        launch: &launch,
        serve_executable: None,
        executable: None,
        home_dir: None,
        launch_cwd: None,
        preferred_port: None,
        background_maintenance: false,
        allow_windows_job_breakaway: false,
        start_lock_held: false,
        launcher_env: &env,
        env_port: None,
    };
    let before = std::fs::read(&home.state_path).unwrap();
    let details = json!({"guard_home": home.home}).to_string();
    let server = serve(
        listener,
        daemon,
        vec![
            Reply::Health(200, CURRENT_HEALTH, None),
            Reply::Details(details),
        ],
    );
    let deadline = Deadline(Some(Instant::now() + Duration::from_secs(5)));
    if under_lock {
        let _lock = start_lock(&home.home, deadline).unwrap_or_else(|failure| {
            panic!("fixture could not lock the home: {}", failure.reply());
        });
        let context = Context {
            caller: &caller,
            request: &request,
            deadline,
            current: launch["state"].as_object().unwrap().clone(),
        };
        assert!(
            matches!(locked(&context, true), Ok(Selection::ReadOnly(live)) if !live.exact_install)
        );
    } else {
        assert!(matches!(
            ensure_for_claude(&caller, &request, deadline),
            Ok(None)
        ));
    }
    assert_eq!(server.join().unwrap(), ["/healthz", "/v1/healthz/details"]);
    assert_eq!(std::fs::read(&home.state_path).unwrap(), before);
    assert_eq!(home.home.join(START_LOCK_FILE).exists(), under_lock);
}

#[cfg(unix)]
#[test]
fn claude_session_start_defers_to_the_selected_compatible_peer() {
    selected_compatible_peer(false);
}

#[cfg(unix)]
#[test]
fn claude_session_start_preserves_a_peer_selected_after_locking() {
    selected_compatible_peer(true);
}
