//! A loop over a pattern whose body opens each name with a redirection, as
//! `for f in *.md; do wc -l < "$f"; done`, reads exactly the files the
//! pattern matches, so it is decided like the loop written over those names.

use crate::git_helper_fixture::github_controls;
use serde_json::json;
use std::path::{Path, PathBuf};

fn fixture(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/loop-glob-redirect-fixtures")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("home/project")).unwrap();
    std::fs::create_dir_all(root.join("home/.ssh")).unwrap();
    for file in ["a.md", "b.md", "notes.txt"] {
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

#[test]
fn a_loop_over_a_pattern_reads_each_match_through_a_redirect() {
    let root = fixture("reads");
    for harness in ["codex", "omp", "claude-code"] {
        for command in [
            "for f in *.md; do wc -l < \"$f\"; done",
            "for f in *.md; do wc -l < $f; done",
            "for f in *.md; do cat < \"$f\" | head -1; done",
            "for f in *.md; do echo \"$f $(wc -l < \"$f\")\"; done",
            "for f in notes.txt ?.md; do wc -c < \"$f\"; done",
        ] {
            let (action, reason) = decision(&root, harness, command);
            assert_eq!(action, "allow", "{harness}: {command} => {reason}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn a_loop_over_a_pattern_keeps_its_review_when_a_match_or_the_body_is_not_a_read() {
    let root = fixture("refused");
    let project = root.join("home/project");
    std::os::unix::fs::symlink(root.join("home/.ssh/id_ed25519"), project.join("key.md")).unwrap();
    std::fs::write(project.join("server.key"), "fixture\n").unwrap();
    for harness in ["codex", "omp", "claude-code"] {
        for command in [
            // A match that is a link to a private key.
            "for f in *.md; do wc -l < \"$f\"; done",
            // A key-named match.
            "for f in *.key; do wc -l < \"$f\"; done",
            // The body writes, or runs what it reads.
            "for f in *.txt; do wc -l < \"$f\" > counts.txt; done",
            "for f in *.txt; do sh < \"$f\"; done",
            // A step before the loop could add a match first.
            "ln -s ../.ssh/id_ed25519 z.txt; for f in *.txt; do wc -l < \"$f\"; done",
        ] {
            let (action, reason) = decision(&root, harness, command);
            assert_ne!(action, "allow", "{harness}: {command} => {reason}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}
