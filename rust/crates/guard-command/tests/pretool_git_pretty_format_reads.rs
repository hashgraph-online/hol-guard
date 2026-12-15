#![cfg(unix)]
//! A pretty-format string is text Git prints, never a path it reads. A
//! changelog bullet (`--pretty=format:'* %s'`) or the `?` in `%G?` made the
//! path screens read the string as a glob that could select a credential
//! file, so ordinary log and show reads were held for review. Only the
//! attached `--format=` and `--pretty=` values are exempt: a word after `--`,
//! or after a bare `--format`, is still a pathspec and keeps every screen.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::path::{Path, PathBuf};

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-git-pretty-format-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let cleanup = FixtureCleanup(root.clone());
    let project = root.join("project");
    std::fs::create_dir_all(&project).unwrap();
    let git = |arguments: &[&str]| {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&project)
            .args(arguments)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", &root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Example Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.com")
            .env("GIT_COMMITTER_NAME", "Example Author")
            .env("GIT_COMMITTER_EMAIL", "author@example.com")
            .status()
            .unwrap();
        assert!(status.success(), "git {arguments:?}");
    };
    git(&["init", "--quiet", "-b", "main"]);
    git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/example-org/app-portal.git",
    ]);
    std::fs::write(project.join("README.md"), "# App portal\n").unwrap();
    git(&["add", "README.md"]);
    git(&["commit", "--quiet", "-m", "docs: add the readme"]);
    git(&["update-ref", "refs/remotes/origin/main", "HEAD"]);
    (root, cleanup)
}

fn decide(root: &Path, harness: &str, command: &str) -> String {
    let controls = fixture::github_controls("default");
    let result = fixture::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        root.to_str(),
        root.join("project").to_str(),
    );
    format!("{} {}", result.decision, result.reason_code)
}

const ALLOWED: &[&str] = &[
    "git log -5 --pretty=format:'* %s (%h)'",
    "git log -1 --format='* %s' HEAD",
    "git log origin/main..HEAD --format='* %s' --reverse",
    "git log -1 --format='author=%an <%ae>%nsig=%G?' HEAD",
    "git show --no-patch --pretty=format:'* %s%n%n%b' HEAD",
    "git log -1 --pretty='format:* %s' HEAD",
];

#[test]
fn a_pretty_format_bullet_is_printed_text_not_a_glob() {
    let (root, _cleanup) = checkout("allowed");
    for harness in ["claude-code", "codex", "omp", "qoder"] {
        for command in ALLOWED {
            assert_eq!(
                decide(&root, harness, command),
                "allow native_exact_safe_command",
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_glob_outside_an_attached_format_value_keeps_its_screen() {
    let (root, _cleanup) = checkout("screened");
    for command in [
        "git log -1 -- '.env*'",
        "git log -1 --format='* %s' -- '.env*'",
        "git log -1 -- '--format=.env*'",
    ] {
        let decision = decide(&root, "claude-code", command);
        assert!(!decision.starts_with("allow"), "{command}: {decision}");
    }
}
