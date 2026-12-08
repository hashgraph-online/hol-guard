#![cfg(unix)]

//! Read sequences after a `cd` that run longer than a dozen steps. A `for`
//! loop over a few words with a pipeline body unrolls into one step per
//! command per word, so `cd <dir> && for d in a b c; do printf ...; grep
//! ... | sed ... | tr ... | cut ...; echo; done` is sixteen steps. The same
//! reads without the `cd`, or spelled with a path instead, were allowed;
//! after a `cd` the sequence proof stopped at twelve steps and asked.

use crate::git_helper_fixture as fixture;
use fixture::*;
use serde_json::json;
use std::path::{Path, PathBuf};

struct Space {
    home: PathBuf,
    project: PathBuf,
    sibling: PathBuf,
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn space(label: &str) -> (Space, FixtureCleanup) {
    // Stay out of the system temporary root so no ancestor carries a
    // toolchain file or a protected prefix of its own.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-long-cd-sequences")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let project = home.join("code/app-portal");
    let sibling = home.join("code/service-api");
    for repository in [&project, &sibling] {
        std::fs::create_dir_all(repository).unwrap();
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(["init", "--quiet"])
            .env("HOME", std::env::temp_dir())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap();
        assert!(status.success());
    }
    let methods =
        "{\"methods\": [\"Page.navigate\", \"Page.reload\", \"Dom.focus\", \"Css.enable\"]}\n";
    write(&sibling.join("README.md"), "# service-api\n");
    write(&sibling.join("contracts/methods.json"), methods);
    write(&sibling.join(".env"), "SYNTHETIC_ONLY=fixture\n");
    write(&project.join("README.md"), "# app-portal\n");
    write(&project.join("src/notes.md"), "Page Dom Css\n");
    write(&project.join("contracts/methods.json"), methods);
    write(&home.join(".ssh/id_rsa"), "synthetic fixture\n");
    (
        Space {
            home,
            project,
            sibling,
        },
        FixtureCleanup(root),
    )
}

fn decide(space: &Space, harness: &str, command: &str) -> guard_contracts::PreToolResultV1 {
    evaluate_pre_tool_envelope_with_context(
        harness,
        "PreToolUse",
        &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
        None,
        None,
        space.home.to_str(),
        space.project.to_str(),
    )
}

fn check(space: &Space, allowed: &[String], reviewed: &[String]) {
    for harness in ["codex", "claude-code"] {
        for command in allowed {
            let result = decide(space, harness, command);
            assert_eq!(
                result.decision, "allow",
                "{harness} `{command}`: {}",
                result.reason_code
            );
        }
        for command in reviewed {
            let result = decide(space, harness, command);
            assert_ne!(result.decision, "allow", "{harness} `{command}`");
        }
    }
}

const PIPELINE_LOOP: &str = "for d in Page Dom Css; do printf '%s: ' $d; grep -oE \"\\\"$d\\.[A-Za-z]+\\\"\" contracts/methods.json | sed \"s/\\\"$d\\.//;s/\\\"//\" | tr '\\n' ' ' | cut -c1-40; echo; done";

fn repeated(step: &str, count: usize, separator: &str) -> String {
    vec![step; count].join(separator)
}

#[test]
fn long_read_sequences_after_cd_are_allowed() {
    let (space, _cleanup) = space("allowed");
    let sibling = space.sibling.to_str().unwrap();
    let allowed = vec![
        // The loop body unrolled: one step per command per word.
        format!("cd ../service-api && {PIPELINE_LOOP}"),
        format!("cd {sibling} && {PIPELINE_LOOP}"),
        format!("cd ../service-api; {PIPELINE_LOOP}"),
        format!("cd contracts && {}", PIPELINE_LOOP.replace("contracts/", "")),
        format!(
            "cd ../service-api && for d in Page Dom Css Input Target Browser Runtime Network; do grep -c $d contracts/methods.json; echo; done"
        ),
        format!(
            "cd src && for d in Page Dom Css Input Target Browser Runtime Network; do printf '%s: ' $d; grep -c \"$d\" ../README.md; done"
        ),
        // The same reads written out by hand.
        format!(
            "cd ../service-api && {}",
            repeated("grep -c Page contracts/methods.json", 14, "; ")
        ),
        format!(
            "cd ../service-api; {}",
            repeated("grep -c Page contracts/methods.json | head -1", 7, "; ")
        ),
        format!(
            "cd ../service-api && {} || echo none; echo done",
            repeated("grep -c Page contracts/methods.json", 13, " && ")
        ),
        format!(
            "cd ../service-api && {}",
            repeated("git status --short", 13, "; ")
        ),
    ];
    let reviewed = vec![
        // A credential read late in a long sequence is still found.
        format!(
            "cd ../service-api && {}; cat .env",
            repeated("grep -c Page contracts/methods.json", 13, "; ")
        ),
        format!(
            "cd ../service-api && for f in README.md README.md README.md README.md README.md .env; do cat $f; echo; done"
        ),
        format!(
            "cd ../service-api; {}; cat ~/.ssh/id_rsa",
            repeated("grep -c Page contracts/methods.json", 13, "; ")
        ),
        // A removal late in a long sequence is still found.
        format!(
            "cd ../service-api && {}; rm -rf ~/notes",
            repeated("grep -c Page contracts/methods.json", 13, "; ")
        ),
        format!(
            "cd ../service-api && for d in Page Dom Css; do grep -c $d contracts/methods.json; rm -rf ~/notes; done"
        ),
    ];
    check(&space, &allowed, &reviewed);
}

#[test]
fn a_long_chain_of_later_cds_is_answered_quickly() {
    // Each later `cd` splits the chain and proves the rest again, so these
    // proofs keep a short bound while the flat one-`cd` proof does not.
    let (space, _cleanup) = space("nested");
    for separator in ["; ", " && "] {
        let command = format!("{}{separator}ls | head -1", repeated("cd .", 40, separator));
        for harness in ["codex", "claude-code"] {
            let started = std::time::Instant::now();
            decide(&space, harness, &command);
            let spent = started.elapsed();
            assert!(
                spent < std::time::Duration::from_secs(10),
                "{harness} `{command}` took {spent:?}"
            );
        }
    }
}

#[test]
fn long_read_sequences_without_cd_stay_allowed() {
    let (space, _cleanup) = space("baseline");
    let allowed = vec![
        PIPELINE_LOOP.to_owned(),
        repeated("grep -c Page contracts/methods.json", 14, "; "),
    ];
    check(&space, &allowed, &[]);
}
