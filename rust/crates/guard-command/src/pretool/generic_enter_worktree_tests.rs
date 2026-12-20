//! `EnterWorktree` with only `path` moves the session into a worktree that
//! already exists, so it is admitted for Claude Code and Qoder. Creating a
//! worktree, a folder that is not a working tree, and a working tree in a
//! hidden home folder keep the review.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use super::{MAX_GIT_FILE_BYTES, REASON_CODE};
use crate::pretool::regular_file::read_small_regular_no_follow;

const HARNESSES: [&str; 2] = ["qoder", "claude-code"];

struct Home {
    home: PathBuf,
    project: PathBuf,
}

fn home(name: &str) -> Home {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/guard-enter-worktree")
        .join(name);
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let project = home.join("projects/storefront");
    for (path, body) in [
        ("projects/storefront/.git/HEAD", "ref: refs/heads/main\n"),
        ("projects/storefront/src/lib.rs", "pub fn item() {}\n"),
        (
            "projects/storefront-review/.git",
            "gitdir: ../storefront/.git/worktrees/storefront-review\n",
        ),
        (
            "projects/storefront/.claude/worktrees/checkout-flow/.git",
            "gitdir: ../../../.git/worktrees/checkout-flow\n",
        ),
        ("projects/notes/readme.md", "notes\n"),
        (".secrets/vault/.git/HEAD", "ref: refs/heads/main\n"),
        ("projects/not-a-tree/.git", "not a pointer\n"),
        ("projects/empty-pointer/.git", "gitdir: \n"),
        ("secrets/service.py/.git/HEAD", "ref: refs/heads/main\n"),
        ("secrets/service.py/src/main.py", "print()\n"),
    ] {
        let file = home.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, body).unwrap();
    }
    Home {
        home: std::fs::canonicalize(home).unwrap(),
        project: std::fs::canonicalize(project).unwrap(),
    }
}

fn evaluate(fixture: &Home, harness: &str, input: Value) -> (String, String) {
    let cwd = fixture.project.to_string_lossy().into_owned();
    let payload = json!({
        "hook_event_name": "PreToolUse", "tool_name": "EnterWorktree", "tool_input": input,
        "tool_use_id": "call-1", "session_id": "session-1", "cwd": cwd,
        "workspace_dirs": [cwd], "permission_mode": "yolo", "model": "auto",
        "transcript_path": "/transcripts/session-1.jsonl",
    });
    let result = crate::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &payload,
        None,
        None,
        fixture.home.to_str(),
        fixture.project.to_str(),
    );
    (
        result.minimum_action.to_string(),
        result.reason_code.to_string(),
    )
}

fn path_of(fixture: &Home, relative: &str) -> String {
    fixture.home.join(relative).to_string_lossy().into_owned()
}

#[test]
fn entering_an_existing_worktree_is_allowed() {
    let fixture = home("allowed");
    let inputs = [
        json!({"path": path_of(&fixture, "projects/storefront")}),
        json!({"path": path_of(&fixture, "projects/storefront-review")}),
        json!({"path": path_of(&fixture, "projects/storefront/.claude/worktrees/checkout-flow")}),
        json!({"path": ".claude/worktrees/checkout-flow"}),
        json!({"path": "../storefront-review"}),
    ];
    for harness in HARNESSES {
        for input in &inputs {
            let (action, code) = evaluate(&fixture, harness, input.clone());
            assert_eq!(
                (action.as_str(), code.as_str()),
                ("allow", REASON_CODE),
                "{harness} {input}"
            );
        }
    }
}

#[test]
fn creating_or_entering_anything_else_keeps_the_review() {
    let fixture = home("reviewed");
    let link = fixture.home.join("projects/linked-tree");
    std::fs::create_dir_all(&link).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(fixture.project.join(".git"), link.join(".git")).unwrap();
    // A named pipe in place of the `.git` pointer must not hold the worker.
    let pipe_tree = fixture.home.join("projects/pipe-tree");
    std::fs::create_dir_all(&pipe_tree).unwrap();
    #[cfg(unix)]
    assert!(std::process::Command::new("mkfifo")
        .arg(pipe_tree.join(".git"))
        .status()
        .unwrap()
        .success());
    let inputs = [
        json!({"name": "checkout-flow"}),
        json!({}),
        json!({"path": path_of(&fixture, "projects/storefront"), "name": "checkout-flow"}),
        json!({"path": path_of(&fixture, "projects/notes")}),
        json!({"path": path_of(&fixture, "projects/not-a-tree")}),
        json!({"path": path_of(&fixture, "projects/missing")}),
        json!({"path": path_of(&fixture, ".secrets/vault")}),
        json!({"path": path_of(&fixture, "projects/linked-tree")}),
        json!({"path": path_of(&fixture, "projects/empty-pointer")}),
        json!({"path": path_of(&fixture, "secrets/service.py")}),
        json!({"path": path_of(&fixture, "projects/pipe-tree")}),
        json!({"path": "~/projects/storefront"}),
        json!({"path": ""}),
        json!({"path": ["projects/storefront"]}),
    ];
    for harness in HARNESSES {
        // A worktree the call would create keeps the review outright.
        for input in &inputs[..3] {
            let (action, code) = evaluate(&fixture, harness, input.clone());
            assert_ne!(action, "allow", "{harness} {input} {code}");
        }
        for input in &inputs {
            let (_, code) = evaluate(&fixture, harness, input.clone());
            assert_ne!(code, REASON_CODE, "{harness} {input}");
        }
    }
}

#[test]
fn the_home_folder_and_other_harnesses_keep_the_review() {
    let fixture = home("home-tree");
    std::fs::create_dir_all(fixture.home.join(".git")).unwrap();
    std::fs::write(fixture.home.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let at_home = json!({"path": fixture.home.to_string_lossy()});
    for harness in HARNESSES {
        let (action, code) = evaluate(&fixture, harness, at_home.clone());
        assert_ne!(action, "allow", "{harness} {code}");
    }
    let project = json!({"path": path_of(&fixture, "projects/storefront")});
    for harness in ["codex", "cursor", "omp"] {
        let (_, code) = evaluate(&fixture, harness, project.clone());
        assert_ne!(code, REASON_CODE, "{harness}");
    }
}

#[test]
fn the_pointer_reader_refuses_links_and_oversized_files() {
    let fixture = home("pointer-reader");
    let pointer = fixture.home.join("projects/storefront-review/.git");
    assert!(read_small_regular_no_follow(&pointer, MAX_GIT_FILE_BYTES).is_ok());
    let large = fixture.home.join("projects/large-pointer");
    std::fs::write(&large, "x".repeat(MAX_GIT_FILE_BYTES as usize + 1)).unwrap();
    assert!(read_small_regular_no_follow(&large, MAX_GIT_FILE_BYTES).is_err());
    #[cfg(unix)]
    {
        let link = fixture.home.join("projects/pointer-link");
        std::os::unix::fs::symlink(&pointer, &link).unwrap();
        assert!(read_small_regular_no_follow(&link, MAX_GIT_FILE_BYTES).is_err());
    }
}
