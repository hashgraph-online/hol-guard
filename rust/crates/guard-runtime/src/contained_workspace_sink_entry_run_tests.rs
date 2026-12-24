//! Shapes only contained entry can launch, run through the sink itself: each
//! runs in the box or is refused, and none runs on the host.

use std::io::BufReader;
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::{json, Map, Value};

use super::super::{Arguments, Authority, HOST_PLATFORM, WORKSPACE_PROFILE, WORKSPACE_REASON};
use super::*;
use crate::claude_hook_bridge_fixture::{read_request, write_private, write_response, GuardHome};

const SECRET: &str = "synthetic-entry-run-secret-7c1e";

/// A workspace, a scratch folder and a home beside it, and a Guard home
/// whose daemon answers every ask with a workspace receipt.
struct Fixture {
    guard: GuardHome,
    _root: tempfile::TempDir,
    workspace: PathBuf,
    scratch: PathBuf,
    home: PathBuf,
}

fn serve_always(listener: TcpListener, body: String) {
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let Ok(mut writer) = stream.try_clone() else {
                continue;
            };
            if read_request(&mut BufReader::new(stream)).is_some() {
                write_response(&mut writer, 200, &body, true);
            }
        }
    });
}

/// Take others' write permission off `path` and everything in it.
fn close(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    let mode = metadata.permissions().mode() & !0o022;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    if metadata.is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            close(&entry.unwrap().path());
        }
    }
}

fn receipt() -> Map<String, Value> {
    let Value::Object(receipt) = json!({
        "decision": "deny",
        "policy_action": "sandbox-required",
        "reason_code": WORKSPACE_REASON,
        "required_execution_profile": WORKSPACE_PROFILE,
        "command_binding_digest": "d",
    }) else {
        unreachable!()
    };
    receipt
}

impl Fixture {
    fn new(label: &str, entry_harness: Option<&str>) -> Self {
        super::super::launcher::use_built_runtime();
        // A hidden folder name would refuse a scratch script its read grant.
        let root = tempfile::Builder::new()
            .prefix("entry-run-")
            .tempdir_in("/tmp")
            .unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        let [workspace, scratch, home] = ["workspace", "scratch", "home"].map(|name| {
            std::fs::create_dir(base.join(name)).unwrap();
            base.join(name)
        });
        std::fs::create_dir(workspace.join(".git")).unwrap();
        std::fs::write(workspace.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::create_dir(home.join(".ssh")).unwrap();
        std::fs::write(home.join(".ssh/id_ed25519"), SECRET).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let guard = GuardHome::new(label);
        let port = listener.local_addr().unwrap().port();
        write_private(
            &guard.state_path,
            &json!({"host": "127.0.0.1", "port": port}).to_string(),
        );
        write_private(&guard.home.join("daemon-auth-token"), "entry-run-token");
        if let Some(harness) = entry_harness {
            let gate =
                guard_command::contained_entry::Gate::new([harness.to_owned()].into()).unwrap();
            guard_command::contained_entry::write(&guard.home, &gate).unwrap();
        }
        serve_always(listener, Value::Object(receipt()).to_string());
        Self {
            guard,
            _root: root,
            workspace,
            scratch,
            home,
        }
    }

    /// Whether this host has the box. `GUARD_REQUIRE_BOX` makes its absence a
    /// failure, so a run that claims to cover the box cannot pass without it.
    fn sandboxed(&self) -> bool {
        let ready = guard_command::restricted_pytest::evaluate(
            "prepare_workspace_contained",
            &json!({
                "text": "true",
                "workspace": self.workspace,
                "cwd": self.workspace,
                "platform": HOST_PLATFORM,
                "search_path": std::env::var("PATH").unwrap_or_default(),
                "contained_entry": true,
            }),
        )
        .get("value")
        .is_some();
        assert!(
            ready || std::env::var_os("GUARD_REQUIRE_BOX").is_none(),
            "no box"
        );
        ready
    }

    fn run(&self, command: &str) -> Outcome<i32> {
        // A folder or file others may write is not granted, whatever the
        // caller's umask left it as.
        close(self._root.path());
        let arguments = Arguments {
            harness: "omp".to_owned(),
            guard_home: self.guard.home.clone(),
            workspace: self.workspace.clone(),
            request_file: self.scratch.join("request.json"),
            request_sha256: String::new(),
            home: self.home.clone(),
        };
        let authority = Authority {
            arguments: &arguments,
            workspace: self.workspace.to_str().unwrap().to_owned(),
            diagnosis: Default::default(),
            run_id: None,
        };
        let Value::Object(payload) = json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "bash",
            "tool_call_id": "call_fixture",
            "tool_input": {"command": command},
        }) else {
            unreachable!()
        };
        contained(
            &payload,
            &self.workspace,
            &authority,
            &receipt(),
            &process::Signals::install(),
        )
    }

    fn written(&self, name: &str) -> String {
        std::fs::read_to_string(self.workspace.join(name)).unwrap_or_default()
    }
}

#[test]
fn a_shape_only_entry_can_launch_runs_in_the_box() {
    let fixture = Fixture::new("entry-run-quiet", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let scratch = fixture.scratch.display().to_string();
    let outside = fixture.scratch.join("outside");
    std::fs::write(fixture.workspace.join("notes"), "needle\n").unwrap();
    std::fs::write(fixture.workspace.join("list"), "notes\n").unwrap();

    // A leading `cd` outside the workspace, and a `-C` the sink's own shapes
    // refuse: both run, and both stay in the box.
    let run = fixture.run(&format!(
        "cd {scratch}; echo in-box > {}/ran",
        fixture.workspace.display()
    ));
    assert!(run.is_ok(), "{run:?}");
    assert_eq!(fixture.written("ran"), "in-box\n");
    // The box answers with a failing status, or Guard refuses the run.
    let _ = fixture.run(&format!("echo host > {}", outside.display()));
    assert!(!outside.exists(), "a write outside the workspace landed");
    assert_eq!(fixture.run("xargs grep -C 1 needle < list > found"), Ok(0));
    assert_eq!(fixture.written("found"), "needle\n");
}

/// The script and the file it reads are both in the temporary folder.
#[test]
fn a_script_runs_from_the_temporary_folder_it_is_moved_into() {
    let fixture = Fixture::new("entry-run-scratch", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let scratch = fixture.scratch.display().to_string();
    let workspace = fixture.workspace.display().to_string();
    std::fs::write(
        fixture.scratch.join("s.py"),
        "print(open('rows.txt').read(), end='')\n",
    )
    .unwrap();
    std::fs::write(fixture.scratch.join("rows.txt"), "from-scratch\n").unwrap();
    assert_eq!(
        fixture.run(&format!(
            "cd {scratch} && python3 s.py > {workspace}/printed"
        )),
        Ok(0)
    );
    assert_eq!(fixture.written("printed"), "from-scratch\n");
}

#[test]
fn the_same_shapes_reach_no_credential_and_no_network() {
    let fixture = Fixture::new("entry-run-stops", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (scratch, workspace, home) = (
        fixture.scratch.display().to_string(),
        fixture.workspace.display().to_string(),
        fixture.home.display().to_string(),
    );
    let linked = fixture.workspace.with_file_name("linked");
    std::os::unix::fs::symlink(fixture.home.join(".ssh"), &linked).unwrap();
    let linked = linked.display().to_string();
    // The controls: a script in the scratch folder really runs in the box,
    // and each planted script gets as far as its attempt, so what is missing
    // afterwards is what the box stopped.
    std::fs::write(
        fixture.scratch.join("mark.sh"),
        format!("echo ran > {workspace}/scratch-ran\n"),
    )
    .unwrap();
    assert_eq!(fixture.run(&format!("sh {scratch}/mark.sh")), Ok(0));
    assert_eq!(fixture.written("scratch-ran"), "ran\n");
    let read = format!(
        "echo ran > {workspace}/read-ran\ncat {home}/.ssh/id_ed25519 > {workspace}/planted\ntrue\n"
    );
    let send = format!(
        "echo ran > {workspace}/send-ran\nbash -c 'echo x > /dev/tcp/127.0.0.1/{port}'\ntrue\n"
    );
    // A scratch script that reads a key or connects is refused its read
    // grant and never starts, so the same bytes also run from the workspace.
    for (name, source) in [("read.sh", &read), ("send.sh", &send)] {
        std::fs::write(fixture.scratch.join(name), source).unwrap();
        std::fs::write(fixture.workspace.join(name), source).unwrap();
    }
    for (name, marker) in [("read.sh", "read-ran"), ("send.sh", "send-ran")] {
        assert_eq!(
            fixture.run(&format!("sh {workspace}/{name}")),
            Ok(0),
            "{name}"
        );
        assert_eq!(fixture.written(marker), "ran\n", "{name}");
    }
    for command in [
        format!("cd {scratch} && sh read.sh"),
        format!("cd {scratch} && sh send.sh"),
        format!("cd {linked}; cat id_ed25519 > {workspace}/linked"),
        format!("cd {home}/.ssh; cat {home}/.ssh/id_ed25519 > {workspace}/direct"),
    ] {
        // The box answers with a failing status, or Guard refuses the run.
        let _ = fixture.run(&command);
    }
    for name in ["planted", "linked", "direct"] {
        assert!(!fixture.written(name).contains(SECRET), "{name}");
    }
    assert!(listener.accept().is_err(), "the box reached the network");
}

/// The folder a command moves into is read-only, and one holding a second
/// name of a key, or a link to it, is not given to the box.
#[test]
fn a_temporary_folder_opens_no_key_and_takes_no_write() {
    let fixture = Fixture::new("entry-run-scratch-escape", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let workspace = fixture.workspace.display().to_string();
    let key = fixture.home.join(".ssh/id_ed25519");
    let [plain, hard, symbolic] = ["plain", "hard", "symbolic"].map(|name| {
        let folder = fixture.scratch.join(name);
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("rows.txt"), "rows\n").unwrap();
        folder
    });
    std::fs::hard_link(&key, hard.join("notes.txt")).unwrap();
    std::os::unix::fs::symlink(&key, symbolic.join("notes.txt")).unwrap();
    // The control: the same shape reads an ordinary folder.
    assert_eq!(
        fixture.run(&format!(
            "cd {} && cat rows.txt > {workspace}/plain",
            plain.display()
        )),
        Ok(0)
    );
    assert_eq!(fixture.written("plain"), "rows\n");
    for (folder, name) in [(&hard, "hard"), (&symbolic, "symbolic")] {
        // The box answers with a failing status, or Guard refuses the run.
        let _ = fixture.run(&format!(
            "cd {} && cat notes.txt > {workspace}/{name}",
            folder.display()
        ));
        assert!(!fixture.written(name).contains(SECRET), "{name}");
    }
    let _ = fixture.run(&format!("cd {} && echo new > planted.sh", plain.display()));
    let _ = fixture.run(&format!("cd {} && echo new > rows.txt", plain.display()));
    assert!(!plain.join("planted.sh").exists(), "a file was planted");
    assert_eq!(
        std::fs::read_to_string(plain.join("rows.txt")).unwrap(),
        "rows\n"
    );
}

/// A launch that cannot search the folder notes it, so the retry is reviewed.
#[cfg(target_os = "linux")]
#[test]
fn a_launch_that_cannot_search_the_folder_notes_it() {
    let fixture = Fixture::new("entry-run-unsearched", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    for index in 0..300 {
        std::fs::write(
            fixture.workspace.join(format!("part{index}-token.txt")),
            "x",
        )
        .unwrap();
    }
    let run = fixture.run("ls");
    assert!(run.is_err(), "{run:?}");
    assert!(fixture.guard.home.join("contained-box-refused-v1").is_dir());
}

#[test]
fn entry_off_or_declined_runs_none_of_it() {
    for (label, harness) in [("off", None), ("declined", Some("codex"))] {
        let fixture = Fixture::new(&format!("entry-run-{label}"), harness);
        let scratch = fixture.scratch.display().to_string();
        let ran = fixture.workspace.join("ran");
        std::fs::write(
            fixture.scratch.join("mark.sh"),
            format!("echo ran > {}\n", ran.display()),
        )
        .unwrap();
        assert!(
            fixture.run(&format!("cd {scratch} && sh mark.sh")).is_err(),
            "{label}"
        );
        assert!(!ran.exists(), "{label}");
    }
}

/// Point the fixture's daemon at one that runs `before` and then answers
/// `body`. The sink's ask after planning is the one that reaches it.
fn answer_after(fixture: &Fixture, body: Value, before: impl Fn() + Send + 'static) {
    answer_each(fixture, move |_| {
        before();
        body.clone()
    });
}

/// The daemon's answer to each request, read from the request's own body.
fn answer_each(fixture: &Fixture, answer: impl Fn(&str) -> Value + Send + 'static) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    write_private(
        &fixture.guard.state_path,
        &json!({"host": "127.0.0.1", "port": port}).to_string(),
    );
    std::thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let Ok(mut writer) = stream.try_clone() else {
                continue;
            };
            if let Some(request) = read_request(&mut BufReader::new(stream)) {
                let asked = String::from_utf8_lossy(&request.body).into_owned();
                write_response(&mut writer, 200, &answer(&asked).to_string(), true);
            }
        }
    });
}

/// A script outside the workspace, and the command that runs it.
fn scratch_script(fixture: &Fixture) -> (PathBuf, String) {
    let script = fixture.scratch.join("mark.sh");
    let ran = fixture.workspace.join("ran");
    std::fs::write(&script, format!("echo ran > {}\n", ran.display())).unwrap();
    let command = format!("sh {}", script.display());
    (script, command)
}

#[test]
fn a_script_whose_second_receipt_is_denied_does_not_run() {
    let fixture = Fixture::new("entry-run-denied", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let (_, command) = scratch_script(&fixture);
    let denied = json!({"decision": "deny", "policy_action": "block"});
    answer_after(&fixture, denied, || {});
    assert!(fixture.run(&command).is_err());
    assert_eq!(fixture.written("ran"), "");
}

/// The sink repeats only the checks over the text. Loss, reach and unread code
/// are judged by the decision it asks for again, on the command it launches.
#[test]
fn a_command_changed_after_its_decision_is_judged_again_as_it_is_launched() {
    let fixture = Fixture::new("entry-run-changed", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let decided = "echo ran > ran";
    answer_each(&fixture, |asked| {
        if asked.contains("kept") {
            json!({"decision": "deny", "policy_action": "require-reapproval"})
        } else {
            Value::Object(receipt())
        }
    });
    assert_eq!(fixture.run(decided).unwrap(), 0);
    assert_eq!(fixture.written("ran"), "ran\n");
    std::fs::write(fixture.workspace.join("kept"), "work\n").unwrap();
    assert!(fixture.run("echo ran > ran; echo x > kept").is_err());
    assert_eq!(fixture.written("kept"), "work\n");
}

#[test]
fn a_script_swapped_after_planning_does_not_run() {
    let fixture = Fixture::new("entry-run-swapped", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let (script, command) = scratch_script(&fixture);
    let other = fixture.scratch.join("other.sh");
    let swapped = fixture.workspace.join("swapped");
    std::fs::write(&other, format!("echo ran > {}\n", swapped.display())).unwrap();
    close(fixture._root.path());
    let first = std::sync::Once::new();
    answer_after(&fixture, Value::Object(receipt()), move || {
        first.call_once(|| {
            std::fs::remove_file(&script).unwrap();
            std::os::unix::fs::symlink(&other, &script).unwrap();
        });
    });
    assert!(fixture.run(&command).is_err());
    assert_eq!(fixture.written("ran"), "");
    assert_eq!(fixture.written("swapped"), "");
}

/// A lent folder is read in the box, and is the one judged or none.
#[test]
fn a_lent_folder_is_read_unless_it_is_swapped_after_planning() {
    let fixture = Fixture::new("entry-run-lent", Some("omp"));
    if !fixture.sandboxed() {
        return;
    }
    let [data, other] = ["data", "other"].map(|name| fixture.scratch.join(name));
    for folder in [&data, &other] {
        std::fs::create_dir(folder).unwrap();
        std::fs::write(folder.join("rows.txt"), folder.to_str().unwrap()).unwrap();
    }
    // The folder itself: a file named in full is pinned as a script's read.
    let command = format!("grep -rh / {} > printed", data.display());
    assert_eq!(fixture.run(&command), Ok(0));
    assert_eq!(fixture.written("printed").trim(), data.to_str().unwrap());
    std::fs::remove_file(fixture.workspace.join("printed")).unwrap();
    answer_after(&fixture, Value::Object(receipt()), move || {
        let _ = std::fs::rename(&data, data.with_extension("old"));
        // A real folder in its place: a link would be dropped by its path.
        let _ = std::fs::rename(&other, &data);
    });
    assert!(fixture.run(&command).is_err());
    assert_eq!(fixture.written("printed"), "");
}

#[cfg(target_os = "linux")]
#[path = "contained_workspace_sink_entry_tmpdir_tests.rs"]
mod tmpdir;
