//! `git merge-tree` runs Git's merge in memory and prints the
//! tree it would produce with any conflicts. Agents run it to ask whether two
//! branches merge cleanly, and it was held for review in every spelling. The
//! conflict check of two commits is a read, with or without `--write-tree`
//! and in the older form that names the base first. A configured merge driver
//! that is a program, `--stdin`, strategy options and the other spellings keep
//! their review.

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
    fixture::git(&home, &repository, &["init", "--quiet"]);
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
        ("git merge-tree HEAD origin/main", "allow"),
        ("git merge-tree main~3 main feature/checkout", "allow"),
        (
            "git merge-tree $(git merge-base HEAD origin/main) HEAD origin/main | head -40",
            "allow",
        ),
        // `--stdin`, strategy options and a mix of the two forms are outside
        // the grammar.
        ("git merge-tree --name-only main~3 main topic", "review"),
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
    // A configured filter, such as the Git LFS filter most machines define,
    // starts only when `merge.renormalize` is on: the check stays a read
    // beside the filter and keeps its review once renormalization is enabled.
    let command = "git merge-tree --write-tree HEAD origin/main";
    fixture::git(
        &home,
        &repository,
        &["config", "filter.lfs.process", "git-lfs filter-process"],
    );
    for harness in HARNESSES {
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_eq!(decision, "allow", "{harness}: filter: {reason_code}");
    }
    fixture::git(&home, &repository, &["config", "merge.renormalize", "true"]);
    for harness in HARNESSES {
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_ne!(decision, "allow", "{harness}: renormalize: {reason_code}");
    }
    fixture::git(
        &home,
        &repository,
        &["config", "--unset", "merge.renormalize"],
    );
    // A merge that meets a gitlink both sides changed opens the submodule's
    // repository under its own configuration, so a repository with a
    // recorded gitlink or a kept submodule repository keeps its review.
    fixture::git(
        &home,
        &repository,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,0123456789abcdef0123456789abcdef01234567,vendor/widgets",
        ],
    );
    for harness in HARNESSES {
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_ne!(decision, "allow", "{harness}: gitlink: {reason_code}");
    }
    fixture::git(
        &home,
        &repository,
        &["rm", "--cached", "--quiet", "vendor/widgets"],
    );
    let modules = repository.join(".git/modules/widgets");
    std::fs::create_dir_all(&modules).unwrap();
    for harness in HARNESSES {
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_ne!(decision, "allow", "{harness}: modules: {reason_code}");
    }
    std::fs::remove_dir_all(repository.join(".git/modules")).unwrap();
    for harness in HARNESSES {
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_eq!(decision, "allow", "{harness}: no submodules: {reason_code}");
    }
    // The driver Git's documentation gives for keeping the current side of a
    // file starts no program worth a review.
    fixture::git(&home, &repository, &["config", "merge.ours.driver", "true"]);
    for harness in HARNESSES {
        for command in [command, "git merge-tree main~3 main feature/checkout"] {
            let (decision, reason_code) = decide(harness, command, &home, &repository);
            assert_eq!(decision, "allow", "{harness}: {command}: {reason_code}");
        }
    }
    // Any other configured driver is a program the merge can start, so the
    // check keeps its review once one is defined.
    for driver in ["true; id", "true %A", "./true"] {
        fixture::git(&home, &repository, &["config", "merge.ours.driver", driver]);
        for harness in HARNESSES {
            let (decision, reason_code) = decide(harness, command, &home, &repository);
            assert_ne!(decision, "allow", "{harness}: {driver}: {reason_code}");
        }
    }
    fixture::git(&home, &repository, &["config", "merge.ours.driver", "true"]);
    fixture::git(
        &home,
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
    // Only a merge-tree check asks for merge drivers: a driver record does
    // not hold another read of the same repository.
    for harness in HARNESSES {
        let command = "git log -1 --oneline";
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_eq!(decision, "allow", "{harness}: {command}: {reason_code}");
    }
}

#[test]
fn a_merge_whose_operand_changed_a_gitlink_keeps_its_review() {
    let (_cleanup, home, repository) = repository_fixture("merge-tree-operands");
    let commit = |message: &str| {
        fixture::git(
            &home,
            &repository,
            &[
                "-c",
                "user.name=Example",
                "-c",
                "user.email=dev@example.com",
                "commit",
                "--quiet",
                "--allow-empty",
                "-m",
                message,
            ],
        );
    };
    std::fs::write(repository.join("README.md"), "storefront\n").unwrap();
    fixture::git(&home, &repository, &["add", "README.md"]);
    commit("base");
    fixture::git(&home, &repository, &["branch", "-M", "main"]);
    fixture::git(
        &home,
        &repository,
        &["checkout", "--quiet", "-b", "feature/docs"],
    );
    std::fs::write(repository.join("NOTES.md"), "notes\n").unwrap();
    fixture::git(&home, &repository, &["add", "NOTES.md"]);
    commit("docs");
    fixture::git(
        &home,
        &repository,
        &["checkout", "--quiet", "-b", "feature/vendor", "main"],
    );
    fixture::git(
        &home,
        &repository,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,0123456789abcdef0123456789abcdef01234567,vendor/widgets",
        ],
    );
    commit("vendor");
    fixture::git(&home, &repository, &["checkout", "--quiet", "main"]);
    // The current index records no gitlink; only the operand does.
    let cases = [
        ("git merge-tree --write-tree feature/docs main", "allow"),
        ("git merge-tree --write-tree main feature/docs", "allow"),
        (
            "git merge-tree --write-tree feature/vendor feature/docs",
            "review",
        ),
        (
            "git merge-tree --write-tree --merge-base=main feature/vendor main",
            "review",
        ),
        ("git merge-tree main main feature/docs", "allow"),
        ("git merge-tree main feature/vendor feature/docs", "review"),
        ("git merge-tree feature/vendor main feature/docs", "review"),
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
    // A path named like the operand, or a submodule `ignore` setting, does
    // not hide the operand's gitlink change.
    let command = "git merge-tree --write-tree feature/vendor feature/docs";
    std::fs::create_dir_all(repository.join("feature/vendor")).unwrap();
    std::fs::write(repository.join("feature/vendor/notes.txt"), "notes\n").unwrap();
    for harness in HARNESSES {
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_ne!(
            decision, "allow",
            "{harness}: same-named path: {reason_code}"
        );
    }
    std::fs::remove_dir_all(repository.join("feature")).unwrap();
    std::fs::write(
        repository.join(".gitmodules"),
        "[submodule \"widgets\"]\n\tpath = vendor/widgets\n\tignore = all\n",
    )
    .unwrap();
    fixture::git(
        &home,
        &repository,
        &["config", "submodule.widgets.ignore", "all"],
    );
    for harness in HARNESSES {
        let (decision, reason_code) = decide(harness, command, &home, &repository);
        assert_ne!(
            decision, "allow",
            "{harness}: ignored submodule: {reason_code}"
        );
    }
}
