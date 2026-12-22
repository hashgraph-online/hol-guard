//! A daemon's answer is marked for the runtime's sink on the same terms as
//! the resident's.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A folder under `/tmp` with a visible name, as an agent's scratch is.
fn scratch(label: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(label)
        .tempdir_in("/tmp")
        .unwrap()
}

fn encoded(path: &std::path::Path) -> String {
    path.to_str().unwrap().replace('/', "%2F")
}

/// The daemon's sandbox requirement for `command`, as the bridge relays it
/// when the resident defers the call.
fn relayed(
    harness: &str,
    command: &str,
    workspace: &std::path::Path,
    home: &str,
    entry: bool,
) -> Value {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let required = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
    });
    let daemon = serve_once(listener, 200, required.to_string());
    // Each call needs a home of its own: the tests run side by side.
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let label = format!("pi-bridge-relay-{}", CALLS.fetch_add(1, Ordering::Relaxed));
    let guard_home = home_with_daemon(&label, port);
    if entry {
        let gate = guard_command::contained_entry::Gate::new([harness.to_owned()].into()).unwrap();
        guard_command::contained_entry::write(&guard_home.home, &gate).unwrap();
    }
    let mut config = home_config(&guard_home, harness);
    config.query = format!(
        "guard-home={}&workspace={}&home={}",
        encoded(&guard_home.home),
        encoded(workspace),
        encoded(std::path::Path::new(home)),
    );
    let data = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "bash",
        "tool_input": { "command": command },
    })
    .to_string();
    let replied = reply_with_direct(&config, &data, soon(), |_, _| Err(DirectMiss::Request));
    daemon.join().unwrap();
    serde_json::from_str(&replied.unwrap().1).unwrap()
}

/// The Python launcher refuses a shell script, a second granted file and a
/// temporary folder, so each daemon answer goes to the runtime's sink.
#[test]
fn a_daemon_requirement_the_runtime_sink_runs_is_marked_for_it() {
    let workspace = scratch("bridge-workspace-");
    let outside = scratch("bridge-scratch-");
    let home = scratch("bridge-home-");
    for (name, text) in [
        ("listing.sh", "#!/bin/sh\nset -eu\nls\n"),
        ("count.py", "import sys\nprint(open(sys.argv[1]).read())\n"),
        ("rows.json", "[]\n"),
        ("more.json", "[]\n"),
    ] {
        std::fs::write(outside.path().join(name), text).unwrap();
    }
    let folder = outside.path().display();
    for command in [
        format!("sh -eu {folder}/listing.sh 2>&1 | tail -20"),
        format!("python3 {folder}/count.py {folder}/rows.json {folder}/more.json"),
        format!("python3 {folder}/count.py < {folder}/rows.json 2>&1 | tail -5"),
    ] {
        for harness in ["omp", "pi"] {
            let answer = relayed(
                harness,
                &command,
                workspace.path(),
                home.path().to_str().unwrap(),
                false,
            );
            assert_eq!(
                answer[NATIVE_SINK_FIELD],
                json!(true),
                "{harness} {command}"
            );
            assert_eq!(answer["policy_action"], json!("sandbox-required"));
        }
    }
}

#[test]
fn a_daemon_requirement_for_a_scratch_folder_command_is_marked_for_the_runtime_sink() {
    let workspace = scratch("bridge-workspace-");
    let outside = scratch("bridge-scratch-");
    let home = scratch("bridge-home-");
    std::fs::write(outside.path().join("listing.sh"), "ls\n").unwrap();
    let folder = outside.path().display();
    // The last is a plain call under contained entry, with nothing outside.
    for command in [
        format!("cd {folder} && sh listing.sh"),
        format!("cd {folder} && pytest -q"),
        "pytest -q".to_owned(),
    ] {
        for harness in ["omp", "pi"] {
            let answer = relayed(
                harness,
                &command,
                workspace.path(),
                home.path().to_str().unwrap(),
                true,
            );
            assert_eq!(
                answer[NATIVE_SINK_FIELD],
                json!(true),
                "{harness} {command}"
            );
        }
    }
}
