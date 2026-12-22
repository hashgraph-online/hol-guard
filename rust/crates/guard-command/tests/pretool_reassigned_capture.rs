//! A name assigned a substitution again later in the chain, as an unrolled
//! loop writes it: `n=$(wc -l < a.md); echo "a.md $n"; n=$(wc -l < b.md);
//! echo "b.md $n"`. Each value holds until the next assignment of the name.

use crate::git_helper_fixture::github_controls;
use serde_json::json;
use std::path::{Path, PathBuf};

fn fixture(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/reassigned-capture-fixtures")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home/project")).unwrap();
    std::fs::create_dir_all(root.join("home/.ssh")).unwrap();
    for file in ["a.md", "b.md"] {
        std::fs::write(root.join("home/project").join(file), "x\n").unwrap();
    }
    std::fs::write(root.join("home/.ssh/id_ed25519"), "fixture\n").unwrap();
    std::fs::canonicalize(root).unwrap()
}

fn decision(root: &Path, harness: &str, command: &str) -> (String, String) {
    let home = root.join("home");
    let cwd = home.join("project");
    let result = guard_command::pretool::evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&github_controls("enabled")),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.minimum_action, result.reason_code)
}

const HARNESSES: [&str; 3] = ["codex", "omp", "claude-code"];

#[test]
fn reassigned_captures_and_the_loops_that_write_them_are_exact_safe() {
    let root = fixture("allow");
    for command in [
        "n=$(wc -l < a.md); echo \"a.md $n\"; n=$(wc -l < b.md); echo \"b.md $n\"",
        "n=$(wc -l a.md); echo \"$n\"; n=$(wc -l b.md); echo \"$n\"",
        "for f in a.md b.md; do n=$(wc -l < \"$f\"); echo \"$f $n\"; done",
        "for f in a.md b.md; do n=$(wc -l \"$f\"); echo \"$f: ${n}\"; done",
        "for f in a.md; do lines=$(wc -l \"$f\")\n echo \"$lines\"; done",
    ] {
        for harness in HARNESSES {
            assert_eq!(
                decision(&root, harness, command),
                ("allow".to_owned(), "native_exact_safe_command".to_owned()),
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn a_capture_whose_body_escapes_the_name_letter_is_exact_safe() {
    // The `n` of `tr -d '\n'` or `printf '%s\n'` follows a backslash and names
    // nothing.
    let root = fixture("escaped");
    for command in [
        "n=$(tr -d '\\n' < a.md); echo \"$n\"",
        "n=$(wc -l < a.md | tr -d '\\n')",
        "n=$(wc -l < a.md | tr -d \"\\n\"); echo \"a.md: $n\"",
        "t=$(tr -d '\\t' < a.md); echo \"$t\"",
        "for f in a.md b.md; do n=$(wc -l < $f | tr -d '\\n'); echo \"$f: $n\"; done",
        "n=$(wc -l < a.md | tr -d '\\n'); echo \"a.md: $n\"; n=$(wc -l < b.md | tr -d '\\n'); echo \"b.md: $n\"",
        "n=$(wc -l < a.md); printf '%s\\n' \"$n\"",
        "n=$(wc -l < a.md); printf \"lines: %s\\n\" \"$n\"",
        "printf 'a\\n'; n=$(wc -l < a.md); echo \"$n\"",
        "for f in a.md b.md; do n=$(wc -l < \"$f\"); printf '%s %s\\n' \"$f\" \"$n\"; done",
        "for f in a.md b.md; do n=$(wc -l < \"$f\"); printf '%s | %s\\n' \"$f\" \"$n\"; done",
        "for f in a.md; do n=$(wc -c < \"$f\"); echo \"$f & $n\"; done",
    ] {
        for harness in HARNESSES {
            assert_eq!(
                decision(&root, harness, command),
                ("allow".to_owned(), "native_exact_safe_command".to_owned()),
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn captures_that_read_secrets_or_run_their_value_keep_their_review() {
    let root = fixture("refused");
    for command in [
        "n=$(wc -l a.md); echo \"$n\"; n=$(cat ~/.ssh/id_ed25519); echo \"$n\"",
        "n=$(wc -l a.md); n=$(cat ~/.ssh/id_ed25519); echo \"$n\"",
        "for f in a.md ~/.ssh/id_ed25519; do n=$(cat \"$f\"); echo \"$n\"; done",
        "n=$(wc -l a.md); echo \"$n\"; n=$(echo rm); $n -rf x",
        "for f in a.md; do n=$(echo rm); $n -rf \"$f\"; done",
        "for f in a.md; do n=$(wc -l \"$f\") sh -c \"$n\"; done",
        "for f in a.md; do PATH=$(pwd); wc -l \"$f\"; done",
        "n=$(tr -d '\\n' < ~/.ssh/id_ed25519); echo \"$n\"",
        "n=$(echo \\$n); echo \"$n\"",
        "for f in a.md; do n=$(wc -l < $f | tr -d '\\n'); $n; done",
        "n=$(wc -l < a.md); eval '[[ \\n -gt 0 ]]'",
        "n=$(wc -l < a.md); printf '%s\\n' \"$n\"; $n",
    ] {
        for harness in HARNESSES {
            let (action, reason) = decision(&root, harness, command);
            assert_ne!(action, "allow", "{harness}: {command} ({reason})");
        }
    }
}

#[test]
fn lowercase_names_the_shell_keeps_only_in_upper_case_are_ordinary() {
    let root = fixture("upper-only");
    for command in [
        "lines=1",
        "columns=80",
        "lines=$(wc -l a.md)\necho \"$lines\"",
        "lines=$(wc -l < a.md); echo \"$lines\"",
        "user=$(whoami); echo \"$user\"",
    ] {
        for harness in HARNESSES {
            assert_eq!(
                decision(&root, harness, command),
                ("allow".to_owned(), "native_exact_safe_command".to_owned()),
                "{harness}: {command}"
            );
        }
    }
}

#[test]
fn lowercase_names_the_shell_keeps_for_itself_stay_refused() {
    let root = fixture("lower-special");
    for command in [
        "path=(/tmp/bin); wc -l a.md",
        "fpath=(/tmp/fn); wc -l a.md",
        "cdpath=/tmp; wc -l a.md",
        "argv=(x); wc -l a.md",
        "reply=x; wc -l a.md",
        "editor=vim; echo \"$editor\"",
        "shell=zsh; echo \"$shell\"",
        "LINES=1; PATH=/tmp/bin; wc -l a.md",
        "lines=$(cat ~/.ssh/id_ed25519); echo \"$lines\"",
    ] {
        for harness in HARNESSES {
            let (action, reason) = decision(&root, harness, command);
            assert_ne!(action, "allow", "{harness}: {command} ({reason})");
        }
    }
}

/// A loop whose body keeps a Git read's output but never reads the loop name
/// runs the same pass each time; it was allowed before captures were written
/// out, and stays allowed. A second capture after a Git read is read out in
/// turn: the name of the first may appear inside `git rev-parse`, which is
/// Git's subcommand word and reads no variable.
#[test]
fn a_loop_that_prints_a_git_read_capture_each_pass_stays_exact_safe() {
    let root = fixture("git-read");
    let project = root.join("home/project");
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&project)
        .status()
        .unwrap();
    assert!(status.success());
    for command in [
        "for i in 1 2 3; do rev=$(git rev-parse --short HEAD); echo \"head $rev\"; done",
        "for i in 1 2; do rev=$(wc -l < a.md); echo \"head $rev\"; done",
        "rev=$(git rev-parse --short HEAD); echo \"head $rev\"; n=$(git rev-parse --short HEAD); echo \"head $n\"",
        "rev=$(git rev-parse --short HEAD); echo \"head $rev\"; n=$(wc -l < a.md); echo \"lines $n\"",
    ] {
        for harness in HARNESSES {
            assert_eq!(decision(&root, harness, command).0, "allow", "{harness}: {command}");
        }
    }
    for command in [
        "for i in 1 2; do rev=$(git rev-parse --short HEAD); $rev; done",
        "rev=$(git rev-parse --short HEAD); n=$(wc -l < a.md); git $rev",
        "rev=$(git rev-parse --short HEAD); echo \"$rev\"; n=$(echo rm); $n -rf a.md",
    ] {
        for harness in HARNESSES {
            assert_ne!(
                decision(&root, harness, command).0,
                "allow",
                "{harness}: {command}"
            );
        }
    }
}
