#![cfg(unix)]

//! `cd <dir> && <reads>; <tail>` and `cd <dir> && <reads> || <tail>`: the
//! tail runs in `<dir>` when the `cd` succeeded and in the original
//! directory when it failed. A `cd` into a directory the shell can enter
//! does not fail, so the tail is proved in that directory alone, and a
//! recursive search there no longer answers for the files of the directory
//! the session started in.

use crate::git_helper_fixture::*;
use serde_json::json;
use std::path::{Path, PathBuf};

struct Space {
    home: PathBuf,
    project: PathBuf,
    sibling: PathBuf,
    keys: PathBuf,
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn space(label: &str) -> (Space, FixtureCleanup) {
    // Stay out of the system temporary root so no ancestor carries a
    // protected prefix of its own.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/pretool-cd-chain-entered")
        .join(format!("{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root = std::fs::canonicalize(root).unwrap();
    let home = root.join("home");
    let project = home.join("code/web-client");
    let sibling = home.join("code/service-api");
    let keys = home.join("code/key-vault");
    // The session starts in a project whose tree holds a dotenv file, so a
    // recursive search there is reviewed.
    write(&project.join("README.md"), "# web-client\n");
    write(&project.join(".env"), "SYNTHETIC_ONLY=fixture\n");
    write(&sibling.join("README.md"), "# service-api fixture\n");
    write(
        &sibling.join("src/lib.rs"),
        "pub fn name() -> &'static str {\n    \"fixture\"\n}\n",
    );
    write(&keys.join("README.md"), "# key-vault fixture\n");
    write(&keys.join(".env"), "SYNTHETIC_ONLY=fixture\n");
    (
        Space {
            home,
            project,
            sibling,
            keys,
        },
        FixtureCleanup(root),
    )
}

fn decision(space: &Space, harness: &str, command: &str) -> guard_contracts::PreToolResultV1 {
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
    for harness in ["claude-code", "codex"] {
        for command in allowed {
            let result = decision(space, harness, command);
            assert_eq!(
                result.decision, "allow",
                "{harness} `{command}`: {}",
                result.reason_code
            );
        }
        for command in reviewed {
            let result = decision(space, harness, command);
            assert_ne!(result.decision, "allow", "{harness} `{command}`");
        }
    }
}

#[test]
fn a_tail_after_a_cd_into_an_enterable_directory_is_proved_there_alone() {
    let (space, _cleanup) = space("entered");
    let sibling = space.sibling.display();
    // The session's own directory still reviews the search on its own.
    check(&space, &[], &["grep -rn fixture .".to_owned()]);
    check(
        &space,
        &[
            format!("cd {sibling} && grep -n name src/lib.rs; grep -rn fixture ."),
            format!("cd {sibling}; grep -rn fixture ."),
            format!("cd {sibling} && head -3 README.md; grep -rln fixture . | head -5"),
            format!("cd {sibling} && ls src || grep -rn fixture ."),
        ],
        &[],
    );
}

#[test]
fn a_tail_keeps_every_screen_of_the_directory_it_runs_in() {
    let (space, _cleanup) = space("screens");
    let sibling = space.sibling.display();
    let keys = space.keys.display();
    let project = space.project.display();
    let missing = space.home.join("code/not-created");
    let missing = missing.display();
    check(
        &space,
        &[],
        &[
            // The entered directory holds a dotenv file of its own.
            format!("cd {keys} && ls; grep -rn fixture ."),
            format!("cd {keys}; cat .env"),
            // A named file in the original directory is read wherever the
            // tail runs.
            format!("cd {sibling} && ls; cat {project}/.env"),
            format!("cd {sibling} && ls || grep -rn fixture {project}"),
            // A step that is not a read keeps its review.
            format!("cd {sibling}; rm -rf src"),
            format!("cd {sibling} && ls || rm -rf src"),
            // A `cd` into a directory that does not exist fails, and the
            // tail then runs in the original directory.
            format!("cd {missing}; grep -rn fixture ."),
        ],
    );
}
