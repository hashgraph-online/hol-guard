//! A variable or setting named for a commit's author is an ordinary name,
//! although it starts with the letters of the sign-in marker.

#![cfg(unix)]

use crate::git_helper_fixture as fixture;

use fixture::{evaluate_pre_tool_envelope_with_context, git_github_controls, FixtureCleanup};
use serde_json::json;

fn workspace(name: &str) -> (std::path::PathBuf, FixtureCleanup) {
    let nonce = crate::unique_nanos::unique_nanos();
    let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "guard-author-{name}-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("project/docs")).unwrap();
    std::fs::write(root.join("project/docs/notes.md"), "one\ntwo\n").unwrap();
    (root.clone(), FixtureCleanup(root))
}

fn evaluate(
    root: &std::path::Path,
    harness: &str,
    command: &str,
) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"Bash", "tool_input":{"command":command}}),
        Some(&git_github_controls("default", "default")),
        None,
        root.to_str(),
        root.join("project").to_str(),
    )
}

#[test]
fn a_variable_named_for_an_author_is_an_ordinary_variable() {
    let (root, _cleanup) = workspace("plain");
    for harness in ["claude-code", "codex", "cursor", "zcode"] {
        for command in [
            "author=$(git config user.name); echo \"$author\"",
            "author=ada; echo \"$author\"; wc -l docs/notes.md",
            "AUTHOR=ada; echo \"$AUTHOR\"; wc -l docs/notes.md",
            "authors=2; echo \"$authors\"; wc -l docs/notes.md",
            "author_email=$(git config user.email); echo \"$author_email\"",
            "commit_author=ada; echo \"$commit_author\"; wc -l docs/notes.md",
            "for author in ada grace; do echo \"$author\"; done; wc -l docs/notes.md",
        ] {
            let result = evaluate(&root, harness, command);
            assert_eq!(
                (result.decision.as_str(), &result.reason_code),
                ("allow", &result.reason_code),
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_sign_in_name_keeps_its_mark() {
    let (root, _cleanup) = workspace("marked");
    for command in [
        "auth=ada; echo \"$auth\"; wc -l docs/notes.md",
        "authorization=ada; echo \"$authorization\"; wc -l docs/notes.md",
        "authority=ada; echo \"$authority\"; wc -l docs/notes.md",
        "author_token=ada; echo \"$author_token\"; wc -l docs/notes.md",
        "author=ada; rm -rf docs; echo \"$author\"",
        "author=$(cat ~/.ssh/id_ed25519); echo \"$author\"",
    ] {
        let result = evaluate(&root, "claude-code", command);
        assert_ne!(result.decision, "allow", "{command}");
    }
}
