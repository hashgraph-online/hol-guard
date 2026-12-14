#![cfg(unix)]

use crate::git_helper_fixture as fixture;

use fixture::{evaluate_with_node, git_github_controls, FixtureCleanup};
use serde_json::json;

const EVALUATION_FAILED: &str = "native_command_extension_evaluation_failed";

fn evaluate(root: &std::path::Path, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_with_node(
        "claude-code",
        "PreToolUse",
        &json!({"tool_name":"Bash", "tool_input":{"command":command}}),
        Some(&git_github_controls("default", "default")),
        root,
        root.join("project").to_str(),
    )
}

fn fixture_root(label: &str) -> std::path::PathBuf {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-quoted-separator-{label}-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    std::fs::write(root.join("project/recent-commits.txt"), "fix\n").unwrap();
    root
}

/// A `|` inside double quotes is a character of the word, so the
/// credential-named `token=` after it starts no command. Reading it as a pipe
/// made the chain an assignment that moves data, and it blocked outright with
/// no approval left to give it.
#[test]
fn a_separator_inside_double_quotes_keeps_the_review_floor() {
    let root = fixture_root("review");
    let _cleanup = FixtureCleanup(root.clone());
    for command in [
        "git log --oneline -3 > recent-commits.txt && hol-guard command explain \"grep -E 'fix|token=' recent-commits.txt\"",
        "git log --oneline -3 > recent-commits.txt && hol-guard command explain \"grep -E 'fix;API_KEY=' recent-commits.txt\"",
        "git log --oneline -3 > recent-commits.txt && hol-guard command explain \"grep -E 'fix&&SECRET=' recent-commits.txt\"",
    ] {
        let result = evaluate(&root, command);
        assert_eq!(
            result.minimum_action, "review",
            "{command}: {} {}",
            result.reason_code, result.reason
        );
        assert_ne!(result.reason_code, EVALUATION_FAILED, "{command}");
    }
}

/// A separator outside the quotes still ends the command, and a substitution
/// inside them still runs, so neither is ever allowed.
#[test]
fn a_live_separator_or_substitution_beside_quotes_is_never_allowed() {
    let root = fixture_root("negative");
    let _cleanup = FixtureCleanup(root.clone());
    for command in [
        "git log --oneline -3 > recent-commits.txt && hol-guard command explain \"fix\" | GIT_SSH_COMMAND=id git fetch",
        "git log --oneline -3 > recent-commits.txt && hol-guard command explain \"fix|$(id)\"",
        "git log --oneline -3 > recent-commits.txt && hol-guard command explain \"fix\\\"|token=x\"; TOKEN=leak hol-guard command explain fix",
        "git log --oneline -3 > recent-commits.txt && hol-guard command explain '\"' | GIT_SSH_COMMAND=id git fetch '\"'",
    ] {
        let result = evaluate(&root, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
