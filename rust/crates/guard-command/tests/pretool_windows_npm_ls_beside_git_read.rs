#![cfg(windows)]
//! `cd <home>/other-project-wt && npm ls 2>&1 | tail -4 && git status --short | tail -4`
//! on Windows.
//!
//! The `npm ls` proof admitted only text filters beside it, so a proven Git
//! read in the same list left the listing unproven. The Git read floor then
//! held `git status` for review because the step before it "could not be
//! proven to leave Git's configuration unchanged". macOS and Linux ran the
//! list in the workspace sandbox; Windows has no Git sandbox and stopped.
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
        .join("../../target/windows-npm-ls-beside-git-read")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let sibling = root.join("other-project-wt");
    std::fs::create_dir_all(sibling.join("node_modules")).unwrap();
    std::fs::write(
        sibling.join("package.json"),
        "{\"name\": \"other-project\", \"version\": \"1.0.0\"}\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("project")).unwrap();
    std::fs::create_dir_all(root.join("AppData/Local/Temp")).unwrap();
    for checkout in [&sibling, &root.join("project")] {
        git(checkout, &["init", "-q"]);
    }
    git(&sibling, &["add", "package.json"]);
    git(&sibling, &["commit", "-q", "-m", "seed"]);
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
    evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        None,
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

fn sibling(home: &Path) -> String {
    home.join("other-project-wt")
        .to_string_lossy()
        .replace('\\', "/")
}

#[test]
fn an_npm_listing_beside_a_git_status_is_read_without_review() {
    let home = home();
    let dir = sibling(&home);
    let mut wrong = Vec::new();
    for command in [
        format!("cd '{dir}' && npm ls 2>&1 | tail -4 && git status --short | tail -4"),
        format!("cd '{dir}' && npm ls && git status --short"),
    ] {
        let decided = action(&home, &command);
        if decided != "allow" {
            wrong.push(format!("{decided}: {command}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_npm_listing_beside_a_git_write_keeps_its_review() {
    let home = home();
    let dir = sibling(&home);
    for command in [
        format!("cd '{dir}' && git checkout -- .npmrc && npm ls && git status --short"),
        format!("cd '{dir}' && git config core.pager less && npm ls && git status --short"),
        format!("cd '{dir}' && npm ls && git -c core.pager=less log -1"),
        format!("cd '{dir}' && npm ls && git log -1"),
    ] {
        assert_ne!(action(&home, &command), "allow", "{command}");
    }
}
