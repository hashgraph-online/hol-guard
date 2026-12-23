//! Claude Code saves a tool result too large to show inline under
//! `~/.claude/projects/<project>/<session id>/tool-results/` and tells the
//! model to read it. The calling session may read its own saved output with
//! the Read tool or a shell read; another session's output, the session
//! transcripts, hidden or linked entries, and the same files read by any other
//! harness keep their review.
#![cfg(unix)]

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const OWN_SESSION: &str = "3f8c50a1-023e-4244-8497-c9d3b0b6a423";
const OTHER_SESSION: &str = "8f36794a-3383-43d1-a882-d89f5f3e9c05";

struct Fixture {
    home: PathBuf,
    workspace: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/pretool-claude-outputs")
            .join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        let home = root.join("home");
        let workspace = root.join("work").join("app-portal");
        std::fs::create_dir_all(&workspace).unwrap();
        let fixture = Self { home, workspace };
        for leaf in [
            format!("{OWN_SESSION}/tool-results/bdwklurz5.txt"),
            format!("{OWN_SESSION}/tool-results/toolu_01abc.json"),
            format!("{OWN_SESSION}/tool-results/.hidden.txt"),
            format!("{OWN_SESSION}/tool-results/notes.log"),
            format!("{OTHER_SESSION}/tool-results/brr2.txt"),
            format!("{OWN_SESSION}.jsonl"),
        ] {
            let path = fixture.project().join(leaf);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "--- PASS: TestMiddleware (0.00s)\n").unwrap();
        }
        let secret = fixture.home.join(".claude/.credentials.json");
        std::fs::write(&secret, "{}\n").unwrap();
        std::os::unix::fs::symlink(&secret, fixture.own("linked.txt")).unwrap();
        fixture
    }

    fn project(&self) -> PathBuf {
        let slug: String = self
            .workspace
            .to_string_lossy()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        self.home.join(".claude/projects").join(slug)
    }

    fn own(&self, leaf: &str) -> String {
        self.project()
            .join(OWN_SESSION)
            .join("tool-results")
            .join(leaf)
            .to_string_lossy()
            .into_owned()
    }

    fn evaluate(
        &self,
        harness: &str,
        mut payload: Value,
        session: Option<&str>,
    ) -> PreToolResultV1 {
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
    }
}

fn read(path: &str) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": {"file_path": path},
    })
}

fn shell(command: &str) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
    })
}

fn allowed(result: &PreToolResultV1) -> bool {
    result.minimum_action == "allow"
}

#[test]
fn claude_code_reads_back_its_own_saved_tool_output() {
    let fixture = Fixture::new("own");
    let text = fixture.own("bdwklurz5.txt");
    let json_output = fixture.own("toolu_01abc.json");
    for payload in [
        read(&text),
        read(&json_output),
        shell(&format!("tail -50 {text}")),
        shell(&format!("grep -n FAIL {text}")),
        shell(&format!("head -40 {json_output}")),
    ] {
        let result = fixture.evaluate("claude-code", payload.clone(), Some(OWN_SESSION));
        assert!(allowed(&result), "{payload}: {}", result.reason_code);
        // The same read without the session's id, from another session, or
        // from another harness keeps its review.
        for (harness, session) in [
            ("claude-code", None),
            ("claude-code", Some(OTHER_SESSION)),
            ("claude-code", Some("../x")),
            ("codex", Some(OWN_SESSION)),
        ] {
            let result = fixture.evaluate(harness, payload.clone(), session);
            assert!(!allowed(&result), "{harness} {session:?} {payload}");
        }
    }
}

#[test]
fn other_claude_session_state_keeps_its_review() {
    let fixture = Fixture::new("other");
    let project = fixture.project();
    for path in [
        project.join(OTHER_SESSION).join("tool-results/brr2.txt"),
        project.join(format!("{OWN_SESSION}.jsonl")),
        PathBuf::from(fixture.own(".hidden.txt")),
        PathBuf::from(fixture.own("notes.log")),
        PathBuf::from(fixture.own("linked.txt")),
    ] {
        let path = path.to_string_lossy().into_owned();
        for payload in [read(&path), shell(&format!("cat {path}"))] {
            let result = fixture.evaluate("claude-code", payload.clone(), Some(OWN_SESSION));
            assert!(!allowed(&result), "{payload}");
        }
    }
}

/// Qoder's spilled output: `~/.qoder/tmp/<project>/tool-outputs/session-<id>/`.
fn qoder_outputs(fixture: &Fixture, session: &str) -> PathBuf {
    let slug = fixture.project();
    fixture
        .home
        .join(".qoder/tmp")
        .join(slug.file_name().unwrap())
        .join("tool-outputs")
        .join(format!("session-{session}"))
}

fn grep(path: &str) -> Value {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Grep",
        "tool_input": {"pattern": "FAIL", "path": path, "output_mode": "content", "-n": true},
    })
}

fn folder_searches(folder: &Path) -> Vec<Value> {
    let folder = folder.to_string_lossy();
    vec![
        grep(&folder),
        shell(&format!("grep -rn FAIL {folder}")),
        shell(&format!("grep -rn FAIL {folder}/")),
        shell(&format!("rg -n FAIL {folder}")),
    ]
}

fn write_output(folder: &Path, leaf: &str) {
    std::fs::create_dir_all(folder).unwrap();
    std::fs::write(folder.join(leaf), "--- FAIL: TestRoute\n").unwrap();
}

#[test]
fn a_harness_searches_its_own_saved_output_folder() {
    let fixture = Fixture::new("folders");
    let qoder = qoder_outputs(&fixture, OWN_SESSION);
    write_output(&qoder, "b02h3bvjq.output");
    write_output(&qoder, "b5jvah007.output");
    write_output(&qoder_outputs(&fixture, OTHER_SESSION), "b6kn2hpl5.output");
    let claude = fixture.project().join(OWN_SESSION).join("tool-results");
    std::fs::remove_file(claude.join("linked.txt")).unwrap();
    for leaf in [".hidden.txt", "notes.log"] {
        std::fs::remove_file(claude.join(leaf)).unwrap();
    }
    for (harness, folder) in [("qoder", &qoder), ("claude-code", &claude)] {
        for payload in folder_searches(folder) {
            let result = fixture.evaluate(harness, payload.clone(), Some(OWN_SESSION));
            assert!(
                allowed(&result),
                "{harness} {payload}: {}",
                result.reason_code
            );
            // Without the session's id, from another session, or from
            // another harness, the hidden folder keeps its review.
            for (other, session) in [
                (harness, None),
                (harness, Some(OTHER_SESSION)),
                ("codex", Some(OWN_SESSION)),
            ] {
                let result = fixture.evaluate(other, payload.clone(), session);
                assert!(!allowed(&result), "{other} {session:?} {payload}");
            }
        }
    }
    // Another session's folder and the tree above the session keep theirs.
    for folder in [
        qoder_outputs(&fixture, OTHER_SESSION),
        qoder.parent().unwrap().to_path_buf(),
    ] {
        for payload in folder_searches(&folder) {
            let result = fixture.evaluate("qoder", payload.clone(), Some(OWN_SESSION));
            assert!(!allowed(&result), "{payload}");
        }
    }
}

#[test]
fn an_output_folder_holding_anything_else_keeps_its_review() {
    for (name, plant) in [
        ("env", ".env"),
        ("notes", "notes.txt"),
        ("hidden", ".b02h3bvjq.output"),
        ("nested", "inner/b02h3bvjq.output"),
    ] {
        let fixture = Fixture::new(&format!("planted-{name}"));
        let qoder = qoder_outputs(&fixture, OWN_SESSION);
        write_output(&qoder, "b02h3bvjq.output");
        let planted = qoder.join(plant);
        write_output(
            planted.parent().unwrap(),
            planted.file_name().unwrap().to_str().unwrap(),
        );
        for payload in folder_searches(&qoder) {
            let result = fixture.evaluate("qoder", payload.clone(), Some(OWN_SESSION));
            assert!(!allowed(&result), "{plant} {payload}");
        }
    }
    // A brace list the shell expands into a session folder and a link
    // spelled as one that leads to another session's folder.
    let fixture = Fixture::new("brace-folder");
    let own = qoder_outputs(&fixture, OWN_SESSION);
    let other = qoder_outputs(&fixture, OTHER_SESSION);
    write_output(&other, "b02h3bvjq.output");
    let tmp = own.ancestors().nth(3).unwrap().to_path_buf();
    let session = own.file_name().unwrap();
    write_output(
        &tmp.join("safe/tool-outputs").join(session),
        "b02h3bvjq.output",
    );
    std::fs::create_dir_all(tmp.join("linked/tool-outputs")).unwrap();
    std::os::unix::fs::symlink(&other, tmp.join("linked/tool-outputs").join(session)).unwrap();
    // Each literal folder holds this session's output, so the check sees an
    // own folder while the shell searches the expanded roots.
    for spelled in ["{safe,linked}", "`echo linked`", "$(echo linked)", "link?d"] {
        let literal = tmp.join(spelled).join("tool-outputs").join(session);
        write_output(&literal, "b02h3bvjq.output");
        for payload in folder_searches(&literal) {
            let result = fixture.evaluate("qoder", payload.clone(), Some(OWN_SESSION));
            assert!(!allowed(&result), "{payload}");
        }
    }
    // A link spelled as the session's folder points somewhere else.
    let fixture = Fixture::new("linked-folder");
    let real = fixture.workspace.join("elsewhere");
    write_output(&real, "b02h3bvjq.output");
    let qoder = qoder_outputs(&fixture, OWN_SESSION);
    std::fs::create_dir_all(qoder.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&real, &qoder).unwrap();
    for payload in folder_searches(&qoder) {
        let result = fixture.evaluate("qoder", payload.clone(), Some(OWN_SESSION));
        assert!(!allowed(&result), "{payload}");
    }
}
