//! Oh My Pi `out://` is the agent's reply channel. A write there shows the
//! user Markdown and the host refuses every read of it as write-only. A host
//! from before the scheme reads the spelling as the relative path
//! `<cwd>/out:/<name>`, so the read passes only while the working folder has
//! no `out:` entry. Names that leave the bounded token form stay reviewed.
#![cfg(unix)]

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use guard_contracts::PreToolResultV1;
use serde_json::{json, Value};

struct Fixture {
    root: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/pretool-omp-reply-reads")
            .join(format!(
                "home-{}-{}",
                std::process::id(),
                crate::unique_nanos::unique_nanos()
            ));
        std::fs::create_dir_all(root.join("home/project")).unwrap();
        Self {
            root: std::fs::canonicalize(root).unwrap(),
        }
    }

    fn run(&self, harness: &str, tool: &str, input: Value) -> PreToolResultV1 {
        let home = self.root.join("home");
        evaluate_pre_tool_envelope_with_context(
            harness,
            "PreToolUse",
            &json!({"tool_name": tool, "tool_input": input}),
            None,
            None,
            home.to_str(),
            home.join("project").to_str(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn reads_of_the_reply_channel_open_nothing_and_pass() {
    let f = Fixture::new();
    for path in [
        "out://",
        "out://summary-ledger-2026-01-02.md",
        "out://baselines.md",
        "out://notes/progress.md",
        "out://summary.md:raw",
        "out://summary.md:1-40",
    ] {
        let result = f.run("omp", "read", json!({"path": path}));
        assert_eq!(result.minimum_action, "allow", "{path}: {}", result.reason);
        assert_eq!(result.reason_code, "native_omp_reply_read", "{path}");
    }
}

#[test]
fn reply_names_outside_the_token_form_stay_reviewed() {
    let f = Fixture::new();
    for path in [
        "out://../summary.md",
        "out://notes/../../summary.md",
        "out://.env",
        "out://notes/.hidden.md",
        "out://~/summary.md",
        "out:///etc/hosts",
        "out://%2e%2e/summary.md",
        "out://summary.md:raw:raw",
        "out://summary.md:x",
        "outs://summary.md",
    ] {
        let result = f.run("omp", "read", json!({"path": path}));
        assert_ne!(result.reason_code, "native_omp_reply_read", "{path}");
        assert_ne!(result.minimum_action, "allow", "{path}");
    }
    // One slash is a project path whose first directory is `out:`; the
    // file-read proof answers for it, not the reply channel.
    let result = f.run("omp", "read", json!({"path": "out:/summary.md"}));
    assert_ne!(result.reason_code, "native_omp_reply_read");
}

#[test]
fn an_out_colon_entry_in_the_working_folder_keeps_the_read_reviewed() {
    // An older host resolves `out://notes/progress.md` to
    // `<cwd>/out:/notes/progress.md`, so an `out:` link there could reach a
    // folder outside the workspace.
    let f = Fixture::new();
    let outside = f.root.join("outside/notes");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("progress.md"), "kept elsewhere\n").unwrap();
    let entry = f.root.join("home/project/out:");
    std::os::unix::fs::symlink(f.root.join("outside"), &entry).unwrap();
    for path in ["out://notes/progress.md", "out://", "out://summary.md:raw"] {
        let result = f.run("omp", "read", json!({"path": path}));
        assert_ne!(result.reason_code, "native_omp_reply_read", "{path}");
        assert_ne!(result.minimum_action, "allow", "{path}");
    }
    // A plain folder of that name is just as much a real path.
    std::fs::remove_file(&entry).unwrap();
    std::fs::create_dir(&entry).unwrap();
    let result = f.run("omp", "read", json!({"path": "out://summary.md"}));
    assert_ne!(result.reason_code, "native_omp_reply_read");
}

#[test]
fn only_the_oh_my_pi_read_tool_gets_the_reply_answer() {
    let f = Fixture::new();
    for harness in ["codex", "claude-code", "cursor"] {
        let result = f.run(harness, "read", json!({"path": "out://summary.md"}));
        assert_ne!(result.reason_code, "native_omp_reply_read", "{harness}");
    }
}
