//! Grok saves a command's output under
//! `~/.grok/sessions/<folder>/<session id>/terminal/` and reads it back. The
//! calling session may read and search its own saved output; another
//! session's output, the chat history beside it, hidden or linked entries, and
//! the same files read by any other harness keep their review.
#![cfg(unix)]

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const OWN_SESSION: &str = "0198c1a2-023e-7244-8497-c9d3b0b6a423";
const OTHER_SESSION: &str = "0198c1a3-3383-73d1-a882-d89f5f3e9c05";

struct Fixture {
    home: PathBuf,
    workspace: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/pretool-grok-outputs")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let fixture = Self {
            home: root.join("home"),
            workspace: root.join("work/app-portal"),
        };
        std::fs::create_dir_all(&fixture.workspace).unwrap();
        for leaf in [
            format!("{OWN_SESSION}/terminal/call-01ab.log"),
            format!("{OWN_SESSION}/terminal/.hidden.log"),
            format!("{OWN_SESSION}/terminal/call-01ab.json"),
            format!("{OWN_SESSION}/chat_history.jsonl"),
            format!("{OWN_SESSION}/system_prompt.txt"),
            format!("{OTHER_SESSION}/terminal/call-02cd.log"),
        ] {
            let path = fixture.sessions().join(leaf);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "--- PASS: TestMiddleware (0.00s)\n").unwrap();
        }
        let secret = fixture.home.join(".grok/auth.json");
        std::fs::write(&secret, "{}\n").unwrap();
        std::os::unix::fs::symlink(&secret, fixture.own("terminal/linked.log")).unwrap();
        fixture
    }

    /// Grok names the folder after the percent-encoded working directory.
    fn sessions(&self) -> PathBuf {
        let folder = self.workspace.to_string_lossy().replace('/', "%2F");
        self.home.join(".grok/sessions").join(folder)
    }

    fn own(&self, leaf: &str) -> String {
        let path = self.sessions().join(OWN_SESSION).join(leaf);
        path.to_string_lossy().into_owned()
    }

    fn allowed(&self, harness: &str, mut payload: Value, session: Option<&str>) -> bool {
        if let Some(session) = session {
            payload["session_id"] = Value::from(session);
        }
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &payload,
            None,
            None,
            self.home.to_str(),
            self.workspace.to_str(),
        )
        .minimum_action
            == "allow"
    }
}

fn call(tool: &str, input: Value) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": input,
    })
}

fn reads(path: &str) -> [Value; 4] {
    [
        call("Read", json!({"target_file": path})),
        call("Grep", json!({"pattern": "FAIL|PASS", "path": path})),
        call("Bash", json!({"command": format!("tail -50 '{path}'")})),
        call("Bash", json!({"command": format!("grep -n FAIL '{path}'")})),
    ]
}

#[test]
fn grok_reads_back_its_own_saved_command_output() {
    let fixture = Fixture::new("own");
    for payload in reads(&fixture.own("terminal/call-01ab.log")) {
        assert!(
            fixture.allowed("grok", payload.clone(), Some(OWN_SESSION)),
            "{payload}"
        );
        for (harness, session) in [
            ("grok", None),
            ("grok", Some(OTHER_SESSION)),
            ("grok", Some("../x")),
            ("claude-code", Some(OWN_SESSION)),
            ("codex", Some(OWN_SESSION)),
        ] {
            assert!(
                !fixture.allowed(harness, payload.clone(), session),
                "{harness} {session:?} {payload}"
            );
        }
    }
}

#[test]
fn grok_names_its_session_in_either_spelling() {
    let fixture = Fixture::new("spelling");
    for mut payload in reads(&fixture.own("terminal/call-01ab.log")) {
        payload["sessionId"] = Value::from(OWN_SESSION);
        assert!(fixture.allowed("grok", payload.clone(), None), "{payload}");
        assert!(
            fixture.allowed("grok", payload.clone(), Some(OWN_SESSION)),
            "{payload}"
        );
        // Two sessions on one call name neither, and only Grok writes this
        // spelling.
        for (harness, session) in [("grok", Some(OTHER_SESSION)), ("claude-code", None)] {
            assert!(
                !fixture.allowed(harness, payload.clone(), session),
                "{harness} {session:?} {payload}"
            );
        }
        payload["sessionId"] = Value::from(OTHER_SESSION);
        assert!(!fixture.allowed("grok", payload.clone(), None), "{payload}");
    }
}

#[test]
fn a_link_to_groks_own_saved_log_keeps_its_review() {
    let fixture = Fixture::new("alias");
    let log = fixture
        .sessions()
        .join(OWN_SESSION)
        .join("terminal/call-01ab.log");
    let alias = fixture.workspace.join("saved.log");
    std::os::unix::fs::symlink(&log, &alias).unwrap();
    let path = alias.to_string_lossy().into_owned();
    for payload in reads(&path) {
        assert!(
            !fixture.allowed("grok", payload.clone(), Some(OWN_SESSION)),
            "{payload}"
        );
    }
}

#[test]
fn other_grok_session_state_keeps_its_review() {
    let fixture = Fixture::new("other");
    let other = fixture.sessions().join(OTHER_SESSION);
    for path in [
        other.join("terminal/call-02cd.log").display().to_string(),
        fixture.own("terminal/.hidden.log"),
        fixture.own("terminal/call-01ab.json"),
        fixture.own("terminal/linked.log"),
        fixture.own("chat_history.jsonl"),
        fixture.own("system_prompt.txt"),
        fixture.own("terminal"),
    ] {
        for payload in reads(&path) {
            assert!(
                !fixture.allowed("grok", payload.clone(), Some(OWN_SESSION)),
                "{payload}"
            );
        }
    }
}
