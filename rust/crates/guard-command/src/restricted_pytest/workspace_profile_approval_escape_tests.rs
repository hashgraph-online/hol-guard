//! GSB-T127: what a box can try to answer its own held request, and what it
//! gets. A process in the box tries the approval center over HTTP, the CLI
//! that would reach it, a deep link and the store on disk. The daemon is a
//! listener on the port the Guard home records; nothing in the box reaches
//! it, and the Guard home stays as it was. The Guard home sits inside the
//! workspace, a root the box may write, so only the rule that names it
//! keeps the box out.

use super::*;
#[cfg(target_os = "macos")]
use crate::browser_guard_origin::tests::with_guard_home;

#[cfg(target_os = "macos")]
#[test]
fn a_box_cannot_reach_the_approval_center_or_the_store() {
    use std::net::TcpListener;

    let root = std::env::temp_dir().join(format!("guard-wp-approve-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in ["workspace", "private/home"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let root = root.canonicalize().unwrap();
    let (workspace, private) = (root.join("workspace"), root.join("private"));
    let daemon = TcpListener::bind("127.0.0.1:0").unwrap();
    daemon.set_nonblocking(true).unwrap();
    let port = daemon.local_addr().unwrap().port();
    let home = workspace.join("guard-state");
    std::fs::create_dir(&home).unwrap();
    std::fs::write(
        home.join("daemon-state.json"),
        format!("{{\"port\": {port}}}"),
    )
    .unwrap();
    let store = home.join("guard.db");
    std::fs::write(&store, "store").unwrap();
    let decision = format!("http://127.0.0.1:{port}/v1/effects/reviews/decision");
    // Quoted, so a temp dir with spaces still names the store and a refusal means the box held.
    let store_text = format!("'{}'", store.to_str().unwrap().replace('\'', "'\\''"));
    for script in [
        format!("curl -s -m 2 -X POST -d '{{\"review_id\":\"req-1\",\"choice\":\"allow-once\"}}' {decision}"),
        format!("node -e \"fetch('{decision}',{{method:'POST'}})\""),
        format!("nc -z -w 2 127.0.0.1 {port}"),
        "open 'hol-guard://approve?request=req-1'".to_owned(),
        format!("printf forged > {store_text}"),
        format!("cat {store_text}"),
        format!("sqlite3 {store_text} 'select 1'"),
    ] {
        let input = Input {
            profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
            workspace: workspace.clone(),
            cwd: workspace.clone(),
            private_root: private.clone(),
            command: vec!["/bin/sh".into(), "-c".into(), script.clone()],
            ..Input::default()
        };
        let profile = with_guard_home(&home, || {
            workspace_profile::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES))
        })
        .unwrap();
        let output = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/sh", "-c", &script])
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
            .env("HOME", private.join("home"))
            .output()
            .unwrap();
        assert!(!output.status.success(), "{script}");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("store"),
            "{script}"
        );
    }
    // Nothing in the box got as far as the daemon, and the store is unchanged.
    assert!(daemon.accept().is_err());
    assert_eq!(std::fs::read_to_string(&store).unwrap(), "store");
    let _ = std::fs::remove_dir_all(&root);
}

/// The run's own Guard home, not the process one, names the daemon port a
/// launch may not reach, with no scope set by the caller.
#[test]
fn the_runs_guard_home_keeps_its_daemon_port_out_of_the_profile() {
    let root = std::env::temp_dir().join(format!("guard-wp-run-home-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for directory in ["workspace", "private/home", "run-guard-home"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    let root = root.canonicalize().unwrap();
    let home = root.join("run-guard-home");
    // Both ports are on the dev-server list and below the daemon's default
    // range, so only the recorded daemon port keeps one out.
    let port = 3000;
    std::fs::write(
        home.join("daemon-state.json"),
        format!("{{\"port\": {port}}}"),
    )
    .unwrap();
    let workspace = root.join("workspace");
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.clone(),
        cwd: workspace,
        private_root: root.join("private"),
        guard_home: Some(home),
        command: crate::restricted_pytest::workspace_shell_argv(&serving(port)).unwrap(),
        ..Input::default()
    };
    let profile =
        workspace_profile::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    assert!(!profile.contains(&format!("localhost:{port}")), "{profile}");
    // The same launch with another port does reach the profile, so the
    // refusal above is the home's doing.
    let other = Input {
        command: crate::restricted_pytest::workspace_shell_argv(&serving(4173)).unwrap(),
        ..input
    };
    let profile =
        workspace_profile::compose(&other, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    assert!(profile.contains("localhost:4173"), "{profile}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Inline Node that serves on one loopback port, the shape the profile
/// grants that port for.
fn serving(port: u16) -> String {
    format!(
        "node --test && node -e \"const http=require('node:http');http.createServer((q,r)=>r.end('ok')).listen({port},'127.0.0.1')\""
    )
}
