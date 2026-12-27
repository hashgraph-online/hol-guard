#![cfg(unix)]

//! Agents often set a private file-creation mask, or raise a resource limit,
//! before the step they came to run: `umask 077 && touch out.txt`,
//! `ulimit -n 4096 && mkdir -p out`. Neither builtin changes directory,
//! renames a file or creates a link, so it may share a chain with the plain
//! writes and reads that are already proven alone. A mask that keeps group
//! and other write bits off can only make a created file more private. A mask
//! that lets others write (`000`, `002`) or a symbolic mask keeps its review.

use guard_command::pretool::evaluate_pre_tool_envelope_with_context;
use serde_json::json;
use std::path::{Path, PathBuf};

fn project(name: &str) -> (PathBuf, PathBuf) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-shell-mask-chains")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("home/project");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
    std::fs::write(project.join("README.md"), "# notes\n").unwrap();
    let home = std::fs::canonicalize(root.join("home")).unwrap();
    (home.clone(), home.join("project"))
}

fn quiet(home: &Path, project: &Path, harness: &str, command: &str) -> (bool, String) {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        home.to_str(),
        project.to_str(),
    );
    (
        result.decision == "allow" && matches!(result.minimum_action.as_str(), "allow" | "warn"),
        result.reason_code,
    )
}

#[test]
fn a_private_mask_or_a_limit_before_a_plain_step_runs_quietly() {
    let (home, project) = project("quiet");
    for harness in ["omp", "claude-code", "codex", "cursor"] {
        for command in [
            "umask",
            "umask -S",
            "umask 022",
            "umask 077 && ls",
            "umask 077 && touch out.txt",
            "umask 022 && printf 'x\\n' > notes.txt",
            "umask 077; mkdir -p out",
            "umask 077; mkdir -p out && touch out/.keep",
            "umask 022 && printf 'retry limit: 3\\n' > notes.txt",
            "(umask 077 && touch out.txt)",
            "umask 077 && mkdir -p build && touch build/.keep",
            "umask 027 && cat README.md",
            "ulimit -n 4096 && printf 'x\\n' > notes.txt",
            "ulimit -n 4096 && mkdir -p out",
            "ulimit -n 4096 && touch out.txt",
        ] {
            let (allowed, reason) = quiet(&home, &project, harness, command);
            assert!(allowed, "{harness}: {command} -> {reason}");
        }
    }
}

#[test]
fn a_mask_that_opens_files_to_others_keeps_its_review() {
    let (home, project) = project("reviewed");
    for harness in ["claude-code", "cursor"] {
        for command in [
            "umask 000",
            "umask 000 && touch out.txt",
            "umask 002 && printf 'x\\n' > notes.txt",
            "umask 020; mkdir -p out",
            "umask a+w && mkdir -p out",
            "umask u=rwx,g=,o= && touch out.txt",
            "umask $(cat mask) && touch out.txt",
        ] {
            let (allowed, reason) = quiet(&home, &project, harness, command);
            assert!(!allowed, "{harness}: {command} -> {reason}");
        }
    }
}
