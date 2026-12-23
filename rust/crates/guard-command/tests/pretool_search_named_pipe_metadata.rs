#![cfg(unix)]

//! A search over a tree whose `.git` pointer or ignore file is a named pipe.
//!
//! The scope proof of a search reads each nested checkout's `.git` pointer
//! and each ignore file it walks past. A blocking open of a named pipe waits
//! for a writer that never comes, so the review never returned, its resident
//! worker stayed stuck, and once every worker was stuck each later hook was
//! refused for running out of time. Every review here has to answer within
//! a few seconds; what it answers is not the point.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Far above a normal review, far below a hung one.
const ANSWER_WITHIN: Duration = Duration::from_secs(20);

struct Fixture {
    root: PathBuf,
    home: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn pipe(path: PathBuf) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let made = Command::new("mkfifo").arg(&path).status().unwrap();
    assert!(made.success(), "mkfifo {}", path.display());
}

/// A checkout at `~/app` with one named pipe at `relative`.
fn fixture(relative: &str) -> Fixture {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-search-named-pipe-metadata")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let app = home.join("app");
    std::fs::create_dir_all(app.join(".git/info")).unwrap();
    write(app.join("src/main.ts"), "export const main = 1;\n");
    write(app.join("lib/util/index.ts"), "export const util = 2;\n");
    pipe(app.join(relative));
    Fixture { root, home }
}

/// Runs the review on its own thread and fails the test when it has not
/// answered in time, instead of hanging the test run with it.
fn answers(f: &Fixture, harness: &str, tool: &str, input: Value) {
    let home = f.home.clone();
    let (harness, tool) = (harness.to_owned(), tool.to_owned());
    let (sender, receiver) = mpsc::channel();
    let label = format!("{harness} {tool} {input}");
    std::thread::spawn(move || {
        let result = evaluate_pre_tool_envelope_with_context(
            &harness,
            "PreToolUse",
            &json!({"tool_name": tool, "tool_input": input}),
            None,
            None,
            home.to_str(),
            home.join("app").to_str(),
        );
        let _ = sender.send(result.minimum_action);
    });
    match receiver.recv_timeout(ANSWER_WITHIN) {
        Ok(action) => assert!(!action.is_empty(), "{label}"),
        Err(_) => panic!("{label}: no answer within {ANSWER_WITHIN:?}"),
    }
}

const PIPES: [&str; 6] = [
    // A nested checkout's `.git` pointer.
    "lib/.git",
    // Ignore files below the search root.
    "lib/.gitignore",
    "lib/.ignore",
    "lib/.rgignore",
    // The repository's own excludes and worktree link.
    ".git/info/exclude",
    ".git/commondir",
];

#[test]
fn a_shell_search_over_a_named_pipe_still_answers() {
    for relative in PIPES {
        let f = fixture(relative);
        for command in ["rg -n util .", "rg -n util lib", "grep -rn util ."] {
            answers(&f, "claude-code", "Bash", json!({"command": command}));
        }
    }
}

#[test]
fn a_tool_search_over_a_named_pipe_still_answers() {
    for relative in PIPES {
        let f = fixture(relative);
        answers(&f, "omp", "grep", json!({"pattern": "util", "path": "."}));
        answers(&f, "omp", "glob", json!({"path": "**/*.ts"}));
        answers(
            &f,
            "claude-code",
            "Grep",
            json!({"pattern": "util", "path": "."}),
        );
    }
}

/// A linked worktree beside the project whose administrative `commondir` is
/// a named pipe. Its `.git` pointer is an ordinary file, so a search of it
/// reaches the shared git metadata reader past the pointer check.
#[test]
fn a_sibling_search_over_a_linked_worktree_with_a_named_pipe_still_answers() {
    let f = fixture("lib/util/.keep-pipe");
    let main = f.home.join("main");
    let admin = main.join(".git/worktrees/other");
    let other = f.home.join("other");
    write(main.join("src/main.ts"), "export const main = 1;\n");
    write(
        other.join(".git"),
        &format!("gitdir: {}\n", admin.display()),
    );
    write(other.join("src/util.ts"), "export const util = 3;\n");
    write(
        admin.join("gitdir"),
        &format!("{}\n", other.join(".git").display()),
    );
    pipe(admin.join("commondir"));
    let target = other.display().to_string();
    for command in [
        format!("rg -n util {target}"),
        format!("rg -n util {target}/src"),
        format!("grep -rn util {target}"),
    ] {
        answers(&f, "claude-code", "Bash", json!({"command": command}));
    }
    answers(
        &f,
        "omp",
        "grep",
        json!({"pattern": "util", "path": target}),
    );
}

/// Project files other reviews read before they answer: manifests, tool
/// configuration and lockfiles. Each is a named pipe in turn.
#[test]
fn a_project_command_over_a_named_pipe_manifest_still_answers() {
    for (relative, commands) in [
        (
            "package.json",
            &["npm test", "npm run build", "npx tsc --noEmit"][..],
        ),
        (".npmrc", &["npm install", "npm ci"][..]),
        ("package-lock.json", &["npm ci"][..]),
        ("pyproject.toml", &["pytest -q", "uv run pytest"][..]),
        ("Cargo.toml", &["cargo test", "cargo fmt"][..]),
        ("rust-toolchain.toml", &["cargo build"][..]),
        ("go.mod", &["go test ./..."][..]),
        (".git/config", &["git status", "git log -1"][..]),
        (".git/HEAD", &["git status"][..]),
    ] {
        let f = fixture(relative);
        for command in commands {
            answers(&f, "claude-code", "Bash", json!({"command": command}));
        }
        answers(
            &f,
            "claude-code",
            "Read",
            json!({"file_path": f.home.join("app/src/main.ts")}),
        );
    }
}
