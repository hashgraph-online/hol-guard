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
        "guard-quoted-backtick-{label}-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(root.join("project")).unwrap();
    std::fs::write(root.join("project/README.md"), "| `w` | x |\n").unwrap();
    root
}

/// Quotes start fresh inside a substitution, so a backtick between single
/// quotes there is a character, and an ANSI-C word is the literal it spells.
/// Each of these blocked outright with no approval left to give it.
#[test]
fn a_quoted_backtick_or_ansi_c_word_keeps_the_review_floor() {
    let root = fixture_root("review");
    let _cleanup = FixtureCleanup(root.clone());
    for command in [
        "test \"$(grep -c '^| `w' README.md)\" -eq 3",
        "echo \"$(echo 'a`b')\"",
        "cat <(git show HEAD:README.md | sed -E 's/`a`/b/')",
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

/// `x=$'a'` sets the same literal `x='a'` does, and an escape-free ANSI-C
/// operand beside a substitution compares the same literal its single-quoted
/// spelling does, so each is allowed like that spelling.
#[test]
fn an_ansi_c_assignment_is_allowed_like_its_single_quoted_spelling() {
    let root = fixture_root("allow");
    let _cleanup = FixtureCleanup(root.clone());
    for (written, spelled) in [
        ("x=$'a'; echo \"$x\"", "x='a'; echo \"$x\""),
        ("x=$'a'", "x='a'"),
        (
            "test \"$(git show HEAD:README.md)\" = $'a'",
            "test \"$(git show HEAD:README.md)\" = 'a'",
        ),
    ] {
        let result = evaluate(&root, written);
        assert_eq!(
            result.minimum_action, "allow",
            "{written}: {}",
            result.reason_code
        );
        assert_eq!(
            result.minimum_action,
            evaluate(&root, spelled).minimum_action,
            "{written}"
        );
    }
}

/// A backtick the shell runs, a program name an ANSI-C word spells, and a
/// substitution joined to an ANSI-C word are never allowed.
#[test]
fn a_live_backtick_or_a_spelled_program_is_never_allowed() {
    let root = fixture_root("negative");
    let _cleanup = FixtureCleanup(root.clone());
    for command in [
        "echo \"$(echo '`')\" `id`",
        "echo \"$(echo `id`)\"",
        "cat <(echo '`' ; `id`)",
        "$'\\x72m' -rf build",
        "x=$'a'$(id)",
        "x=$'a'`id`",
    ] {
        let result = evaluate(&root, command);
        assert_ne!(
            result.minimum_action, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
