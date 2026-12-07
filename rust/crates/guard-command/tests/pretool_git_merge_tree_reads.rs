//! `git merge-tree --write-tree` runs Git's merge in memory and prints the
//! tree it would produce with any conflicts. Agents run it to ask whether two
//! branches merge cleanly, and it was held for review in every spelling. The
//! conflict check of two commits is now a read; a configured merge driver,
//! `--stdin`, strategy options and the other spellings keep their review.

use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;

const HARNESSES: &[&str] = &["omp", "cursor", "codex", "claude-code"];

fn decide(
    harness: &str,
    command: &str,
    home: &std::path::Path,
    cwd: &std::path::Path,
) -> (String, String) {
    let result = evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&github_controls("default")),
        None,
        home.to_str(),
        cwd.to_str(),
    );
    (result.decision, result.reason_code)
}

fn git(repository: &std::path::Path, arguments: &[&str]) {
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(arguments)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap()
        .success());
}

/// The root lives under `target/`: on macOS `$TMPDIR` resolves into a
/// location the sensitive-root screen refuses, which would decide the `allow`
/// cases for a reason of its own.
fn repository_fixture(name: &str) -> (FixtureCleanup, std::path::PathBuf, std::path::PathBuf) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-git-merge-tree-reads")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let cleanup = FixtureCleanup(std::fs::canonicalize(&root).unwrap());
    let home = cleanup.0.join("home");
    let repository = cleanup.0.join("workspace/storefront");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&repository).unwrap();
    git(&repository, &["init", "--quiet"]);
    (cleanup, home, repository)
}

#[test]
fn a_write_tree_conflict_check_is_a_read_and_other_spellings_stay_reviewed() {
    let (_cleanup, home, repository) = repository_fixture("merge-tree");
    let parent = repository.parent().unwrap().to_path_buf();
    let cases = [
        ("git merge-tree --write-tree HEAD origin/main", "allow"),
        ("git merge-tree --write-tree origin/main HEAD", "allow"),
        (
            "git merge-tree --write-tree --name-only HEAD origin/main 2>&1 | head -40",
            "allow",
        ),
        (
            "git merge-tree --write-tree --no-messages main feature/checkout; echo $?",
            "allow",
        ),
        (
            "git merge-tree --write-tree --merge-base=main~3 main feature/checkout",
            "allow",
        ),
        // The old three-commit form, `--stdin` and strategy options are
        // outside the grammar.
        ("git merge-tree main~3 main feature/checkout", "review"),
        ("git merge-tree --write-tree --stdin", "review"),
        ("git merge-tree --write-tree -X ours HEAD main", "review"),
        ("git merge-tree --write-tree HEAD", "review"),
    ];
    for (command, expected) in cases {
        for harness in HARNESSES {
            let (decision, reason_code) = decide(harness, command, &home, &repository);
            if expected == "review" {
                assert_ne!(decision, "allow", "{harness}: {command}: {reason_code}");
            } else {
                assert_eq!(decision, expected, "{harness}: {command}: {reason_code}");
            }
        }
    }
    // Agents name the repository with `-C` from the folder above it.
    for command in [
        "git -C storefront merge-tree --write-tree --name-only HEAD origin/main 2>&1 | head -40",
        "git -C storefront merge-tree --write-tree origin/main HEAD",
        "cd storefront && git merge-tree --write-tree --no-messages HEAD HEAD; echo $?",
    ] {
        for harness in HARNESSES {
            let (decision, reason_code) = decide(harness, command, &home, &parent);
            assert_eq!(decision, "allow", "{harness}: {command}: {reason_code}");
        }
    }
    // `merge.renormalize` runs merged blobs through the configured filters,
    // so a check with any filter defined keeps its review.
    git(
        &repository,
        &["config", "filter.custom.clean", "./scripts/clean"],
    );
    for harness in HARNESSES {
        let command = "git merge-tree --write-tree HEAD origin/main";
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_ne!(decision, "allow", "{harness}: {command}: {reason_code}");
    }
    git(&repository, &["config", "--unset", "filter.custom.clean"]);
    // A configured merge driver is a program the merge can start, so the
    // check keeps its review once one is defined.
    git(
        &repository,
        &[
            "config",
            "merge.custom.driver",
            "./scripts/merge-driver %O %A %B",
        ],
    );
    for harness in HARNESSES {
        let command = "git merge-tree --write-tree HEAD origin/main";
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_ne!(decision, "allow", "{harness}: {command}: {reason_code}");
    }
}
