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
    std::fs::create_dir_all(root.join("home/project/src")).unwrap();
    for file in [
        "a.md",
        "b.md",
        "notes.txt",
        "src/one.ts",
        "src/two.ts",
        "src/three.js",
    ] {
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

#[test]
fn a_loop_that_opens_files_is_read_in_a_folder_and_among_other_steps() {
    let root = fixture("steps");
    for harness in ["codex", "omp", "claude-code", "cursor", "zcode"] {
        for command in [
            "for f in src/*.ts; do wc -l < \"$f\"; done",
            "for f in ./src/*.ts a.md; do wc -l < \"$f\"; done",
            "for f in src/*.{ts,js}; do echo \"$(wc -l < \"$f\")\"; done",
            "for f in src/*.ts; do n=$(wc -l < \"$f\"); echo \"$f $n\"; done",
            "for f in src/*.ts; do b=$(basename \"$f\" .ts); echo \"$b\"; done",
            "ls src; for f in src/*.ts; do echo \"$(wc -l < \"$f\")\"; done",
            "echo start; for f in *.md; do wc -l < \"$f\"; done; ls src",
            "cd ./src && for f in *.ts; do wc -l < \"$f\"; done",
            // Written names among other steps read the same way.
            "echo start; for f in a.md b.md; do wc -l < \"$f\"; done",
            "ls src; for f in a.md b.md; do echo \"$f: $(wc -l < \"$f\")\"; done",
            "for f in a.md b.md; do echo \"$(head -1 \"$f\")\"; done; ls src",
        ] {
            let (action, reason) = decision(&root, harness, command);
            assert_eq!(action, "allow", "{harness}: {command} => {reason}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_loop_among_other_steps_hides_none_of_them() {
    let root = fixture("steps-refused");
    std::fs::write(root.join("home/project/src/server.key"), "fixture\n").unwrap();
    std::fs::write(root.join("home/project/.env"), "SAMPLE=fixture\n").unwrap();
    for harness in ["codex", "omp", "claude-code"] {
        for command in [
            "for f in src/*; do wc -l < \"$f\"; done",
            "for f in src/*.key; do echo \"$(head -1 \"$f\")\"; done",
            "for f in ../.ssh/*; do wc -l < \"$f\"; done",
            "for f in src/*.ts; do wc -l < \"$f\"; done; rm -rf src",
            "rm -rf src; for f in *.md; do wc -l < \"$f\"; done",
            "for f in src/*.ts; do wc -l < \"$f\"; done; cat .env",
            "cat < .env; for f in a.md b.md; do wc -l < \"$f\"; done",
            "ls src; for f in a.md .env; do wc -l < \"$f\"; done",
            "ls src; for f in src/*.ts; do sh < \"$f\"; done",
            "echo a; for f in src/*.ts; do wc -l < \"$f\" > ~/.zshrc; done",
            "ln -s ../.ssh/id_ed25519 z.md; for f in *.md; do wc -l < \"$f\"; done",
            "cd src && for f in *.key; do wc -l < \"$f\"; done",
        ] {
            let (action, reason) = decision(&root, harness, command);
            assert_ne!(action, "allow", "{harness}: {command} => {reason}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}
