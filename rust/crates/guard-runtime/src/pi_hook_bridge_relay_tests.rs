//! A daemon's answer is marked for the runtime's sink on the same terms as
//! the resident's.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A folder under `/tmp` with a visible name, as an agent's scratch is.
/// The name must not hold `-C`, which the sink reads as a package manager's folder flag, so an
/// underscore comes before its random letters.
fn scratch(label: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(label)
        .tempdir_in("/tmp")
        .unwrap()
}

fn encoded(path: &std::path::Path) -> String {
    path.to_str().unwrap().replace('/', "%2F")
}

fn required() -> Value {
    json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": "native_workspace_containment_required",
        "required_execution_profile": "workspace-contained-v1",
    })
}

/// The gate a call runs under.
#[derive(Clone, Copy, PartialEq)]
enum Under {
    Nothing,
    Entry,
    Broker,
}

/// The session every relayed call names.
const SESSION: &str = "relay-session";

/// What the bridge relays for `input` when the resident defers the call and
/// the daemon says `said`.
fn relayed_as(
    harness: &str,
    input: Value,
    said: &Value,
    workspace: &std::path::Path,
    home: &str,
    under: Under,
) -> Value {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let daemon = serve_once(listener, 200, said.to_string());
    // Each call needs a home of its own: the tests run side by side.
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let label = format!("pi-bridge-relay-{}", CALLS.fetch_add(1, Ordering::Relaxed));
    let guard_home = home_with_daemon(&label, port);
    if under == Under::Entry {
        let gate = guard_command::contained_entry::Gate::new([harness.to_owned()].into()).unwrap();
        guard_command::contained_entry::write(&guard_home.home, &gate).unwrap();
    }
    if under == Under::Broker {
        use guard_egress_broker::gate::{self, Gate};
        let gate = Gate::new(
            [harness.to_owned()].into(),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        gate::write(&guard_home.home, &gate).unwrap();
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
        "tool_input": input,
        "session_id": SESSION,
    })
    .to_string();
    let replied = reply_with_direct(&config, &data, soon(), |_, _| Err(DirectMiss::Request));
    daemon.join().unwrap();
    serde_json::from_str(&replied.unwrap().1).unwrap()
}

/// The daemon's sandbox requirement for `command`, as relayed.
fn relayed(
    harness: &str,
    command: &str,
    workspace: &std::path::Path,
    home: &str,
    entry: bool,
) -> Value {
    let under = if entry { Under::Entry } else { Under::Nothing };
    let input = json!({ "command": command });
    relayed_as(harness, input, &required(), workspace, home, under)
}

#[test]
fn a_scratch_log_call_and_a_brokered_fetch_are_marked_for_the_runtime_sink() {
    let workspace = scratch("bridge-workspace_");
    let home = scratch("bridge-home_");
    let home = home.path().to_str().unwrap();
    for (command, under) in [
        (
            "node ./node_modules/typescript/bin/tsc -p tsconfig.json --noEmit --pretty false \
             > /tmp/hg-typecheck-scratch.log 2>&1 && echo TYPES_CLEAN || echo TYPES_FAILED",
            Under::Nothing,
        ),
        (
            "python3 scripts/fetch.py http://localhost:8080/collect",
            Under::Broker,
        ),
    ] {
        for harness in ["omp", "pi"] {
            let input = json!({ "command": command });
            let answer = relayed_as(harness, input, &required(), workspace.path(), home, under);
            assert_eq!(
                answer[NATIVE_SINK_FIELD],
                json!(true),
                "{harness} {command}"
            );
        }
    }
}

#[test]
fn any_other_daemon_answer_is_relayed_as_sent() {
    let workspace = scratch("bridge-workspace_");
    let home = scratch("bridge-home_");
    let home = home.path().to_str().unwrap();
    let allow = json!({ "decision": "allow", "policy_action": "allow" });
    let block = json!({ "decision": "deny", "policy_action": "block" });
    let plain = json!({ "command": "pytest -q" });
    // A directory outside the workspace, which the runtime's sink does not run.
    let elsewhere = json!({ "command": "pytest -q", "cwd": "/usr/share" });
    for (input, said) in [
        (plain.clone(), &allow),
        (plain, &block),
        (elsewhere, &required()),
    ] {
        for harness in ["omp", "pi"] {
            let answer = relayed_as(
                harness,
                input.clone(),
                said,
                workspace.path(),
                home,
                Under::Entry,
            );
            assert_eq!(&answer, said, "{harness} {input}");
        }
    }
}

/// The mark says the runtime's sink launches the call, so a folder the sink
/// refuses must not carry it, however the call names that folder.
#[test]
fn a_folder_change_is_marked_only_when_the_runtime_sink_follows_it() {
    let fixture = scratch("bridge-folders_");
    let outside = scratch("bridge-outside_");
    let root = std::fs::canonicalize(fixture.path()).unwrap();
    for directory in [
        "home/app/.git",
        "home/app/sub",
        "home/report/.git",
        "linked",
    ] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    std::os::unix::fs::symlink("/usr/share", root.join("linked/out")).unwrap();
    std::fs::write(outside.path().join("listing.sh"), "ls\n").unwrap();
    let (home, workspace) = (root.join("home"), root.join("home/app"));
    let at = |folder: &str| root.join(folder).display().to_string();
    let scratch_root = std::fs::canonicalize(outside.path()).unwrap();
    let marked = |input: Value| {
        ["omp", "pi"].map(|harness| {
            let answer = relayed_as(
                harness,
                input.clone(),
                &required(),
                &workspace,
                home.to_str().unwrap(),
                Under::Entry,
            );
            answer[NATIVE_SINK_FIELD] == json!(true)
        })
    };
    for (folder, command, launched) in [
        (at("home/app"), "pytest -q", true),
        (at("home/app/sub"), "pytest -q", true),
        (at("home/report"), "pytest -q", true),
        (scratch_root.display().to_string(), "sh listing.sh", true),
        (scratch_root.display().to_string(), "pytest -q", true),
        ("/usr/share".to_owned(), "pytest -q", false),
        (at("home"), "pytest -q", false),
        (at("linked"), "pytest -q", false),
    ] {
        for input in [
            json!({ "command": format!("cd {folder} && {command}") }),
            json!({ "command": command, "cwd": folder }),
        ] {
            assert_eq!(marked(input.clone()), [launched; 2], "{input}");
        }
    }
    // The box is given this session's own temporary folder and no other's.
    for harness in ["omp", "pi"] {
        for (session, launched) in [(SESSION, true), ("another-session", false)] {
            let folder = guard_command::contained_session_tmp::create(harness, session).unwrap();
            let input = json!({ "command": format!("cd {} && pytest -q", folder.display()) });
            let answer = relayed_as(
                harness,
                input,
                &required(),
                &workspace,
                home.to_str().unwrap(),
                Under::Entry,
            );
            assert_eq!(
                answer[NATIVE_SINK_FIELD] == json!(true),
                launched,
                "{session}"
            );
        }
    }
    let sub = at("home/app/sub");
    let input = json!({ "command": format!("cd {sub} && cd /usr/share && pytest -q") });
    assert_eq!(marked(input.clone()), [false; 2], "{input}");
}

/// The Python launcher refuses a shell script, a second granted file and a
/// temporary folder, so each daemon answer goes to the runtime's sink.
#[test]
fn a_daemon_requirement_the_runtime_sink_runs_is_marked_for_it() {
    let workspace = scratch("bridge-workspace_");
    let outside = scratch("bridge-scratch_");
    let home = scratch("bridge-home_");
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
    let workspace = scratch("bridge-workspace_");
    let outside = scratch("bridge-scratch_");
    let home = scratch("bridge-home_");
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
