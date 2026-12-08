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

/// Git in the fixture, with no system or user configuration: a global
/// signing key or hook path on the test machine would otherwise reach the
/// seed commit.
fn git(directory: &Path, global: &Path, arguments: &[&str]) {
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", global)
        .current_dir(directory)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// A home with a repository holding one changed file. The returned guard
/// deletes it when the test ends.
fn home() -> (tempfile::TempDir, PathBuf) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/windows-git-quiet-steps");
    std::fs::create_dir_all(&base).unwrap();
    let owner = tempfile::Builder::new()
        .prefix("home-")
        .tempdir_in(&base)
        .unwrap();
    let root = owner.path();
    let global = root.join("gitconfig");
    std::fs::write(&global, "").unwrap();
    let project = root.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(root.join("AppData/Local/Temp")).unwrap();
    std::fs::write(project.join("notes.md"), "# Notes\n").unwrap();
    git(&project, &global, &["init", "-q"]);
    git(&project, &global, &["add", "notes.md"]);
    git(&project, &global, &["commit", "-q", "-m", "seed"]);
    std::fs::write(project.join("notes.md"), "# Notes\n\nMore.\n").unwrap();
    let canonical = std::fs::canonicalize(root).unwrap();
    let text = canonical.to_string_lossy();
    let path = PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text));
    (owner, path)
}

fn action(home: &Path, command: &str) -> (String, String) {
    action_with(home, command, &[])
}

fn action_with(home: &Path, command: &str, names: &[&str]) -> (String, String) {
    let environment = guard_contracts::GuardExecutionEnvironmentV1 {
        path: std::env::var("PATH").unwrap_or_default(),
        environment_names: names.iter().map(|name| (*name).to_owned()).collect(),
        git_config_no_system: names.contains(&"GIT_CONFIG_NOSYSTEM"),
        git_pager_disabled: names.contains(&"GIT_PAGER"),
        environment_digest: "0".repeat(64),
        home: Some(home.to_str().unwrap().to_owned()),
        ..Default::default()
    };
    let project = home.join("project");
    let controls = crate::git_helper_fixture::github_controls("default");
    let result = evaluate_pre_tool_envelope_with_execution_context(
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
    );
    (result.minimum_action, result.reason)
}

#[test]
fn a_quiet_git_add_before_a_git_read_runs_contained() {
    let (_owner, home) = home();
    for command in [
        "git add -A 2>/dev/null; git log -1 --oneline",
        "git add -A 2>&1 && git status --short",
        "git status --short | tail -4 && git log -1 --oneline",
    ] {
        let (decided, reason) = action(&home, command);
        assert!(
            decided == "sandbox-required" || decided == "allow",
            "{decided}: {command}"
        );
        // The Windows sink steps a list of Git steps alone itself; a receipt
        // that names contained checks before Git steps takes another route
        // there, which has no Git sandbox on Windows.
        assert!(
            !reason.contains("then runs the Git steps"),
            "{reason}: {command}"
        );
    }
}

#[test]
fn a_git_list_with_a_file_redirect_or_an_unproven_step_keeps_its_review() {
    let (_owner, home) = home();
    for command in [
        "git add -A 2>/dev/null; git config core.hooksPath hooks; git log -1",
        "git status --short | tee out.txt && git log -1 --oneline",
    ] {
        let (decided, _) = action(&home, command);
        assert!(
            decided != "allow" && decided != "sandbox-required",
            "{decided}: {command}"
        );
    }
}

/// The variables Oh My Pi exports into every shell it starts. The contained
/// run asks Guard again from inside that shell, so its stamp carries them
/// where the hook's did not; `GIT_SEQUENCE_EDITOR` among them made the second
/// answer a review and the contained run fail.
const AGENT_SHELL_GIT_VARIABLES: &[&str] = &[
    "GIT_CONFIG_NOSYSTEM",
    "GIT_EDITOR",
    "GIT_PAGER",
    "GIT_SEQUENCE_EDITOR",
    "GIT_TERMINAL_PROMPT",
];

#[test]
fn the_agent_shell_git_variables_keep_a_quiet_git_list_contained() {
    let (_owner, home) = home();
    let (decided, reason) = action_with(
        &home,
        "git add -A 2>/dev/null; git log -1 --oneline",
        AGENT_SHELL_GIT_VARIABLES,
    );
    assert!(
        decided == "sandbox-required" || decided == "allow",
        "{decided}: {reason}"
    );
}

#[test]
fn a_git_variable_that_steers_a_program_still_keeps_the_review() {
    let (_owner, home) = home();
    for extra in ["GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_EXEC_PATH"] {
        let mut names = AGENT_SHELL_GIT_VARIABLES.to_vec();
        names.push(extra);
        let (decided, _) = action_with(
            &home,
            "git add -A 2>/dev/null; git log -1 --oneline",
            &names,
        );
        assert!(
            decided != "allow" && decided != "sandbox-required",
            "{decided}: {extra}"
        );
    }
    let (decided, _) = action_with(&home, "git rebase -i HEAD", AGENT_SHELL_GIT_VARIABLES);
    assert_ne!(decided, "allow", "git rebase -i");
}

/// `2>/dev/null` only discards Git's own error text and opens no file, so the
/// local write proof that admits `git add -A` and `git add -A >/dev/null`
/// admits it too. Before, the proof kept the redirect and refused its `>`, and
/// a list starting with it fell to containment, which Windows has no Git
/// sandbox for: the agent met a failed contained run instead of a quiet one.
#[test]
fn a_git_add_that_discards_its_error_text_is_a_proven_local_write() {
    let (_owner, home) = home();
    for command in [
        "git add -A 2>/dev/null",
        "git add -A 2>/dev/null; git log -1 --oneline",
        "git add -A 2>/dev/null 2>&1",
        "git add -A 2>&1 2>/dev/null",
    ] {
        let (decided, reason) = action(&home, command);
        assert_eq!(decided, "allow", "{command}: {reason}");
    }
}

/// Error text sent to a file is a real write the proof does not cover.
#[test]
fn a_git_add_that_writes_its_error_text_to_a_file_keeps_its_review() {
    let (_owner, home) = home();
    for command in [
        "git add -A 2>../outside.log",
        "git add -A 2>/dev/null; git config core.hooksPath hooks",
    ] {
        let (decided, _) = action(&home, command);
        assert!(
            decided != "allow" && decided != "sandbox-required",
            "{decided}: {command}"
        );
    }
}

/// A quoted operand spelled like the redirect is data. The Windows parser
/// takes the real redirect out of the words and keeps the operand, so taking
/// the last word off with the redirect would drop the start point and prove
/// a branch at `HEAD` that Git never creates.
#[test]
fn a_quoted_operand_spelled_like_the_redirect_is_never_dropped() {
    let (_owner, home) = home();
    let command = "git checkout -b fresh '2>/dev/null' 2>/dev/null";
    let (decided, reason) = action(&home, command);
    assert_ne!(decided, "allow", "{command}: {reason}");
}
