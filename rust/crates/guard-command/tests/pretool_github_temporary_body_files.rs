#![cfg(unix)]
//! A pull-request or issue body drafted in the shared temporary root, such as
//! `/tmp/pr-body.md`, or in the per-user temporary directory is a common way
//! for an agent to hand Markdown to `gh`. A plain file the user owns, that no
//! one else may write, directly in the sticky shared root now counts as a
//! private body file. A file others may write, a symbolic link, or a file in a
//! nested shared directory keeps the review.

use crate::git_helper_fixture as fixture;
use fixture::FixtureCleanup;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

struct FileCleanup(Vec<PathBuf>);

impl Drop for FileCleanup {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn checkout(label: &str) -> (PathBuf, FixtureCleanup) {
    let root = std::env::temp_dir().join(format!(
        "guard-gh-temporary-bodies-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let project = root.join("project");
    std::fs::create_dir_all(&project).unwrap();
    for arguments in [
        &["init", "--quiet"][..],
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/example-org/app-portal.git",
        ][..],
    ] {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&project)
            .args(arguments)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("HOME", &root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .status()
            .unwrap();
        assert!(status.success(), "git {arguments:?}");
    }
    let root = root.canonicalize().unwrap();
    (root.clone(), FixtureCleanup(root))
}

/// Creates the file exclusively, so nothing planted at the name is written
/// through, and sets its mode on the open handle.
fn body(path: &Path, mode: u32) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(b"## Summary\n\nThe parser now rejects empty input.\n")
        .unwrap();
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .unwrap();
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

#[test]
fn an_owned_body_file_in_a_temporary_root_is_allowed() {
    let (root, _cleanup) = checkout("allow");
    let id = std::process::id();
    let shared = PathBuf::from(format!("/tmp/guard-gh-body-{id}.md"));
    let private = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("guard-gh-body-private-{id}.md"));
    let _files = FileCleanup(vec![shared.clone(), private.clone()]);
    body(&shared, 0o644);
    body(&private, 0o600);
    for file in [shared.display().to_string(), private.display().to_string()] {
        for command in [
            format!("gh pr create --title 'fix: reject empty input' --body-file {file}"),
            format!("gh pr comment 12 --body-file {file}"),
            format!("gh pr edit 12 --body-file {file}"),
            format!("gh issue comment 7 --body-file {file}"),
            format!("gh api repos/example-org/app-portal/issues/12/comments -F body=@{file}"),
        ] {
            for harness in ["qoder", "claude-code", "codex", "omp"] {
                let decision = decide(&root, harness, &command);
                assert!(
                    decision.starts_with("allow"),
                    "{harness}: {command}: {decision}"
                );
            }
        }
    }
}

#[test]
fn a_shared_or_linked_temporary_body_file_keeps_the_review() {
    let (root, _cleanup) = checkout("review");
    let id = std::process::id();
    let writable = PathBuf::from(format!("/tmp/guard-gh-body-writable-{id}.md"));
    let linked = PathBuf::from(format!("/tmp/guard-gh-body-linked-{id}.md"));
    let nested = PathBuf::from(format!("/tmp/guard-gh-body-dir-{id}"));
    let _files = FileCleanup(vec![writable.clone(), linked.clone()]);
    let _nested = FixtureCleanup(nested.clone());
    body(&writable, 0o666);
    std::fs::create_dir(&nested).unwrap();
    std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o777)).unwrap();
    body(&nested.join("body.md"), 0o644);
    std::os::unix::fs::symlink(nested.join("body.md"), &linked).unwrap();
    for file in [
        writable.display().to_string(),
        linked.display().to_string(),
        nested.join("body.md").display().to_string(),
    ] {
        for command in [
            format!("gh pr comment 12 --body-file {file}"),
            format!("gh api repos/example-org/app-portal/issues/12/comments -F body=@{file}"),
        ] {
            let decision = decide(&root, "qoder", &command);
            assert!(!decision.starts_with("allow"), "{command}: {decision}");
        }
    }
}

#[test]
fn a_pull_request_naming_its_repository_and_branches_is_allowed() {
    let (root, _cleanup) = checkout("named");
    let id = std::process::id();
    let shared = PathBuf::from(format!("/tmp/guard-gh-named-body-{id}.md"));
    let _files = FileCleanup(vec![shared.clone()]);
    body(&shared, 0o644);
    let mut spellings = vec![shared.display().to_string()];
    // macOS reaches the shared temporary root through `/private/tmp` too.
    if cfg!(target_os = "macos") {
        spellings.push(format!("/private/tmp/guard-gh-named-body-{id}.md"));
    }
    for file in spellings {
        for command in [
            format!("gh pr create --repo example-org/app-portal --base main --head refactor/native-runtime --title \"refactor(runtime): supervise restricted tests in the native runtime\" --body-file {file}"),
            format!("gh pr create -R example-org/app-portal -B main -H refactor/native-runtime -t 'fix(shell): read line breaks' -F {file}"),
            format!("gh pr create --base main --head refactor/native-runtime --title 'chore: tidy' --body-file {file}"),
            format!("gh pr create --repo example-org/app-portal --title 'chore: tidy' --body-file {file}"),
            format!("gh pr create --draft --repo example-org/app-portal --base main --title 'chore: tidy' --body-file {file}"),
            format!("gh pr create -d -B main -Hrefactor/native-runtime -a @me -l bug -r @me -t 'chore: tidy' -F{file}"),
            format!("gh pr create --assignee @me -t 'chore: tidy' -F {file}"),
            format!("gh pr create -a octo -t 'chore: tidy' -F {file}"),
            format!("gh pr create -a @me -t 'chore: tidy' -F {file}"),
            format!("gh pr create -t 'chore: tidy' -F{file}"),
            "gh pr create -R example-org/app-portal -B main -t 'chore: tidy' -b 'Static summary'".to_owned(),
            // A leading `--repo` does not hide the subcommand from `-A`/`-a`.
            "gh --repo example-org/app-portal pr list -A @me".to_owned(),
            "gh -R example-org/app-portal issue list -a @me".to_owned(),
            "gh pr list -A @me --state open".to_owned(),
        ] {
            for harness in ["qoder", "claude-code", "codex", "omp", "cursor"] {
                let decision = decide(&root, harness, &command);
                assert!(
                    decision.starts_with("allow"),
                    "{harness}: {command}: {decision}"
                );
            }
        }
    }
}

#[test]
fn a_pull_request_for_another_repository_or_with_a_fill_keeps_the_review() {
    let (root, _cleanup) = checkout("named-review");
    let id = std::process::id();
    let shared = PathBuf::from(format!("/tmp/guard-gh-named-review-{id}.md"));
    let _files = FileCleanup(vec![shared.clone()]);
    body(&shared, 0o644);
    let file = shared.display().to_string();
    for command in [
        format!("gh pr create -R other-org/app-portal -B main -t 'chore: tidy' -F {file}"),
        format!("gh pr create -t 'chore: tidy' -f -F {file}"),
        format!("gh pr create -t 'chore: tidy' -b 'inline' -F {file}"),
        format!("gh pr create -t 'chore: tidy' -w -F {file}"),
        format!("gh pr create -t 'chore: tidy' -T template.md -F {file}"),
    ] {
        for harness in ["qoder", "claude-code"] {
            let decision = decide(&root, harness, &command);
            assert!(
                !decision.starts_with("allow"),
                "{harness}: {command}: {decision}"
            );
        }
    }
}

#[test]
fn a_work_tree_body_file_with_attached_letters_is_allowed() {
    let (root, _cleanup) = checkout("attached");
    std::fs::write(root.join("project/README.md"), "# App portal\n").unwrap();
    // `-FREADME.md` carries an `R` inside its attached value, not a `--repo`.
    for command in [
        "gh pr create -d -B main -t 'fix(retry): stop at the limit' -FREADME.md",
        "gh pr create -d -Bmain -Hfix/retry-limit -a @me -r @me -t 'fix(retry): stop at the limit' -FREADME.md",
    ] {
        for harness in ["qoder", "claude-code"] {
            let decision = decide(&root, harness, command);
            assert!(decision.starts_with("allow"), "{harness}: {command}: {decision}");
        }
    }
    // A `--repo` selector in a cluster or an attached value stays reviewed.
    for command in [
        "gh pr create -dRother-org/app -t 'fix(retry): stop at the limit' -FREADME.md",
        "gh pr create -Rother-org/app -t 'fix(retry): stop at the limit' -FREADME.md",
    ] {
        for harness in ["qoder", "claude-code"] {
            let decision = decide(&root, harness, command);
            assert!(
                !decision.starts_with("allow"),
                "{harness}: {command}: {decision}"
            );
        }
    }
}
