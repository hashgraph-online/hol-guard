#![cfg(windows)]
//! `git add -A 2>/dev/null; git log -1 --oneline` on Windows.
//!
//! macOS and Linux run the list in the workspace sandbox. On Windows the
//! planner refused a Git step that ended in `2>/dev/null`, and a list of Git
//! steps alone had no sandboxed part, so the list met the Git read floor's
//! review: Guard could not prove the `git add` before the read leaves Git's
//! configuration unchanged. Each step now runs as a host step, judged on its
//! own by the hook and again by the sink right before it runs.
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::{Path, PathBuf};

fn git(directory: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
        ])
        .args(arguments)
        .current_dir(directory)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

fn home() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/windows-git-quiet-steps")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let project = root.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(root.join("AppData/Local/Temp")).unwrap();
    std::fs::write(project.join("notes.md"), "# Notes\n").unwrap();
    git(&project, &["init", "-q"]);
    git(&project, &["add", "notes.md"]);
    git(&project, &["commit", "-q", "-m", "seed"]);
    std::fs::write(project.join("notes.md"), "# Notes\n\nMore.\n").unwrap();
    let canonical = std::fs::canonicalize(root).unwrap();
    let text = canonical.to_string_lossy();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text))
}

fn action(home: &Path, command: &str) -> String {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let project = home.join("project");
    let controls = crate::git_helper_fixture::github_controls("default");
    evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls),
        None,
        PathContext {
            home_dir: home.to_str(),
            cwd: project.to_str(),
            ..PathContext::default()
        },
        Some(&environment),
    )
    .minimum_action
}

#[test]
fn a_quiet_git_add_before_a_git_read_runs_contained() {
    let home = home();
    for command in [
        "git add -A 2>/dev/null; git log -1 --oneline",
        "git add -A 2>&1 && git status --short",
        "git status --short | tail -4 && git log -1 --oneline",
    ] {
        let decided = action(&home, command);
        assert!(
            decided == "sandbox-required" || decided == "allow",
            "{decided}: {command}"
        );
    }
}

#[test]
fn a_git_list_with_a_file_redirect_or_an_unproven_step_keeps_its_review() {
    let home = home();
    for command in [
        "git add -A 2>/dev/null; git config core.hooksPath hooks; git log -1",
        "git status --short | tee out.txt && git log -1 --oneline",
    ] {
        let decided = action(&home, command);
        assert!(
            decided != "allow" && decided != "sandbox-required",
            "{decided}: {command}"
        );
    }
}
