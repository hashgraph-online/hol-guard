//! A Git object read after a `cd` into another repository, saved to an
//! absolute temporary file. The same read without the redirect, and the same
//! redirect without the `cd`, were both allowed, but together they asked for
//! review: the chain check that admits a temporary write beside plain peers
//! did not count a leading `cd` as one.

use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

fn git(directory: &std::path::Path, arguments: &[&str]) {
    let status = std::process::Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .env("HOME", std::env::temp_dir())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.invalid")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.invalid")
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

struct Space {
    root: std::path::PathBuf,
    home: std::path::PathBuf,
    project: std::path::PathBuf,
    other: std::path::PathBuf,
}

fn space(label: &str) -> (Space, FixtureCleanup) {
    let root = std::path::PathBuf::from("/tmp")
        .join(format!("guard-cd-temp-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root = canonical_spelling(root);
    let home = root.join("home");
    let project = root.join("project");
    let other = root.join("other-project");
    std::fs::create_dir_all(&home).unwrap();
    for repository in [&project, &other] {
        git(&root, &["init", "--quiet", repository.to_str().unwrap()]);
        std::fs::write(repository.join("notes.txt"), "ordinary notes\n").unwrap();
        git(repository, &["add", "-A"]);
        git(repository, &["commit", "--quiet", "-m", "base"]);
    }
    (
        Space {
            root: root.clone(),
            home,
            project,
            other,
        },
        FixtureCleanup(root),
    )
}

fn decide(space: &Space, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        "codex",
        "PreToolUse",
        &json!({"tool_name":"Bash", "tool_input":{"command":command}}),
        None,
        None,
        space.home.to_str(),
        space.project.to_str(),
    )
}

#[cfg(unix)]
#[test]
fn a_git_read_after_cd_saved_to_a_temporary_file_is_allowed() {
    let (space, _cleanup) = space("allow");
    let other = shell_word(&space.other);
    // Spelled the way an agent writes it, not the canonical `/private/tmp`.
    let saved = format!("/tmp/guard-cd-temp-saved-{}.txt", std::process::id());
    for command in [
        format!("git show HEAD:notes.txt > {saved}"),
        format!("cd {other} && git show HEAD:notes.txt > {saved}"),
        format!("cd {other}; git show HEAD:notes.txt > {saved}"),
        format!("cd {other} && git log -1 --format=%h > {saved}"),
    ] {
        let result = decide(&space, &command);
        assert_eq!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

#[cfg(unix)]
#[test]
fn a_cd_does_not_carry_writes_the_temporary_check_refuses() {
    let (space, _cleanup) = space("refuse");
    let other = shell_word(&space.other);
    let saved = format!("/tmp/guard-cd-temp-saved-{}.txt", std::process::id());
    let hidden = shell_word(&space.root.join(".cache").join("saved-notes.txt"));
    for command in [
        // A relative target lands wherever the cd leads.
        format!("cd {other} && git show HEAD:notes.txt > saved-notes.txt"),
        // A hidden component is not a scratch file.
        format!("cd {other} && git show HEAD:notes.txt > {hidden}"),
        // A link planted at the target before the write is not a peer.
        format!("cd {other} && ln -sf ~/.bashrc {saved} && git show HEAD:notes.txt > {saved}"),
        // A second cd after the first is not the leading step.
        format!("cd {other} && cd .. && git show HEAD:notes.txt > {saved}"),
        // A write to the home directory is not temporary.
        format!("cd {other} && git show HEAD:notes.txt > ~/.bashrc"),
    ] {
        let result = decide(&space, &command);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
