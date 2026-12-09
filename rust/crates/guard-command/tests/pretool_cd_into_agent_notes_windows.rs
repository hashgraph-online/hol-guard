#![cfg(windows)]
//! A `cd` into an agent's own notes directory before reading a note, on
//! Windows.
//!
//! The proof was skipped on Windows because it compared the operand with the
//! `\\?\` verbatim form `canonicalize` answers with there, which no operand is
//! written as. It now compares the drive spelling, as the other directory
//! proofs do, so `cd ~/.codex/plans && sed -n 1,5p plan-todo.md` answers like
//! the direct read of the same note.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn home(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-cd-into-agent-notes-windows")
        .join(format!(
            "{name}-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    std::fs::create_dir_all(&root).unwrap();
    let canonical = std::fs::canonicalize(&root).unwrap();
    let spelling = canonical.to_str().unwrap();
    let home = PathBuf::from(spelling.strip_prefix(r"\\?\").unwrap_or(spelling)).join("home");
    for directory in [
        ".codex/plans/.drafts",
        ".claude/projects/sample-app/memory",
        "work/project",
    ] {
        std::fs::create_dir_all(home.join(directory)).unwrap();
    }
    for (path, contents) in [
        (".codex/plans/plan-todo.md", "# Plan\n- step\n"),
        (".codex/auth.json", "{}\n"),
        (".codex/config.toml", "model = \"x\"\n"),
        (".claude/projects/sample-app/memory/MEMORY.md", "- note\n"),
        ("work/project/README.md", "# Project\n"),
    ] {
        std::fs::write(home.join(path), contents).unwrap();
    }
    home
}

fn action(home: &Path, shell_home: &Path, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap(),
        environment_names: vec!["HOME".into(), "PATH".into()],
        environment_digest: "0".repeat(64),
        home: Some(shell_home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let cwd = home.join("work").join("project");
    evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: cwd.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
}

#[test]
fn a_note_read_after_entering_its_directory_is_allowed_on_windows() {
    let home = home("allowed");
    for command in [
        "cd ~/.codex/plans && sed -n 1,5p plan-todo.md",
        "cd ~/.codex/plans && ls",
        "cd ~/.claude/projects/sample-app/memory && sed -n 1,5p MEMORY.md",
    ] {
        assert_eq!(action(&home, &home, command), "allow", "{command}");
    }
}

#[test]
fn the_notes_directory_is_no_wider_door_on_windows() {
    let home = home("review");
    for command in [
        "cd ~/.codex/plans && cat ../auth.json",
        "cd ~/.codex && cat config.toml",
        "cd ~/.codex/plans/.drafts && ls",
        "cd ~/.codex/plans/.. && cat auth.json",
        "cd ~/.codex/plans && touch draft.md",
        "cd ~/.codex/plans && echo step > plan-todo.md",
    ] {
        assert_ne!(action(&home, &home, command), "allow", "{command}");
    }
    // An unquoted `~` expands from the shell's own HOME.
    let other = home.join("work").join("project");
    assert_ne!(
        action(
            &home,
            &other,
            "cd ~/.codex/plans && sed -n 1,5p plan-todo.md"
        ),
        "allow"
    );
}

/// A directory junction, which an unprivileged Windows user can make.
fn junction(link: &Path, target: &Path) {
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J {}", link.display());
}

#[test]
fn a_linked_notes_folder_stays_under_review_on_windows() {
    let home = home("linked");
    let outside = home.parent().unwrap().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("plan-todo.md"), "# Elsewhere\n").unwrap();

    // A notes root that is a junction to a folder outside the notes area.
    let plans = home.join(".codex").join("plans");
    std::fs::remove_dir_all(&plans).unwrap();
    junction(&plans, &outside);
    assert_ne!(
        action(
            &home,
            &home,
            "cd ~/.codex/plans && sed -n 1,5p plan-todo.md"
        ),
        "allow"
    );

    // A child folder of a real notes root that is a junction outside it.
    let memory = home
        .join(".claude")
        .join("projects")
        .join("sample-app")
        .join("memory");
    junction(&memory.join("linked"), &outside);
    assert_ne!(
        action(
            &home,
            &home,
            "cd ~/.claude/projects/sample-app/memory/linked && sed -n 1,5p plan-todo.md"
        ),
        "allow"
    );
}
