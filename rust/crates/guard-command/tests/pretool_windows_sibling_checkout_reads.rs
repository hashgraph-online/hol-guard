#![cfg(windows)]
//! Reads of a sibling checkout from the project on Windows:
//! `ls -la ../other-project/.github` and
//! `cd ../other-project && git show HEAD:notes.md > /tmp/notes.md`.
//!
//! Both are allowed on macOS and Linux and went to review on Windows: the
//! hidden-directory listing refused every `..` there, and every `git show`
//! of a file met the `astextplain` text converter Git for Windows installs.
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
        .join("../../target/windows-sibling-checkout-reads")
        .join(format!(
            "home-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
    let sibling = root.join("other-project");
    std::fs::create_dir_all(sibling.join(".github/workflows")).unwrap();
    std::fs::write(sibling.join(".github/workflows/.keep"), "").unwrap();
    std::fs::write(sibling.join("notes.md"), "# Notes\n").unwrap();
    std::fs::create_dir_all(root.join("project")).unwrap();
    std::fs::create_dir_all(root.join("AppData/Local/Temp")).unwrap();
    std::fs::create_dir_all(root.join(".ssh")).unwrap();
    std::fs::write(root.join(".ssh/id_ed25519"), "INERT KEY\n").unwrap();
    for checkout in [&sibling, &root.join("project")] {
        git(checkout, &["init", "-q"]);
    }
    git(&sibling, &["add", "notes.md", ".github"]);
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

#[test]
fn a_sibling_checkout_is_read_without_review() {
    let home = home();
    let mut wrong = Vec::new();
    for command in [
        "ls -la ../other-project/.github",
        "ls ../other-project/.github/workflows",
        "cd ../other-project && git show HEAD:notes.md",
    ] {
        let decided = action(&home, command);
        if decided != "allow" {
            wrong.push(format!("{decided}: {command}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_sibling_read_into_the_home_keeps_its_review() {
    let home = home();
    for command in [
        "ls -la ../.ssh",
        "cd ../other-project && git show HEAD:notes.md > ../.ssh/authorized_keys",
    ] {
        assert_ne!(action(&home, command), "allow", "{command}");
    }
}

/// Only the installer's exact `astextplain` driver is accepted: a repository
/// that points the same driver name at its own program keeps the review.
#[test]
fn a_repository_textconv_program_keeps_its_review() {
    let home = home();
    let sibling = home.join("other-project");
    git(
        &sibling,
        &["config", "diff.astextplain.textconv", "sh ./convert.sh"],
    );
    std::fs::write(sibling.join(".gitattributes"), "*.md diff=astextplain\n").unwrap();
    let command = "cd ../other-project && git show HEAD:notes.md";
    assert_ne!(action(&home, command), "allow", "{command}");
}
