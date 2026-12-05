#![cfg(windows)]
//! Git Bash keeps its temporary folder at `/tmp`, which is the profile's
//! `AppData\Local\Temp` when `TEMP` and `TMP` name it. A Git read whose output
//! goes to a scratch file there, by redirect or by `--output`, is the same
//! bounded write the POSIX spelling already proves, so it keeps its proof
//! instead of falling to review.

#[allow(dead_code)]
#[path = "support/git_helper_fixture.rs"]
mod git_helper_fixture;

use git_helper_fixture::{canonical_spelling, evaluate_pre_tool_envelope_with_context};
use serde_json::json;
use std::path::{Path, PathBuf};

const ROOT_VARIABLE: &str = "GUARD_WINDOWS_TMP_WRITE_FIXTURE_ROOT";

struct Fixture {
    home: PathBuf,
    repository: PathBuf,
    root: PathBuf,
    owned: bool,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.owned {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

/// A home with the profile's `AppData\Local\Temp` and one committed project.
fn fixture(label: &str) -> Fixture {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-windows-tmp-writes-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let repository = home.join("project");
    std::fs::create_dir_all(repository.join("src")).unwrap();
    std::fs::create_dir_all(home.join("AppData").join("Local").join("Temp")).unwrap();
    std::fs::write(home.join(".gitconfig"), "").unwrap();
    let home = canonical_spelling(&home);
    let repository = canonical_spelling(&repository);
    git_helper_fixture::git(&home, &repository, &["init", "--quiet"]);
    git_helper_fixture::git(&home, &repository, &["config", "user.name", "Fixture"]);
    git_helper_fixture::git(
        &home,
        &repository,
        &["config", "user.email", "fixture@example.invalid"],
    );
    std::fs::write(repository.join("src/a.ts"), "export {};\n").unwrap();
    git_helper_fixture::git(&home, &repository, &["add", "-A"]);
    git_helper_fixture::git(&home, &repository, &["commit", "--quiet", "-m", "base"]);
    std::fs::write(repository.join("src/a.ts"), "export const a = 1;\n").unwrap();
    Fixture {
        home,
        repository,
        root,
        owned: true,
    }
}

/// Runs `body` with `TEMP` and `TMP` set to the fixture profile's folder.
/// Both are process-wide, so the test runs itself again in a child process.
fn with_profile_temp(label: &str, test: &str, body: fn(&Fixture)) {
    if let Some(root) = std::env::var_os(ROOT_VARIABLE) {
        let root = PathBuf::from(root);
        let home = canonical_spelling(root.join("home"));
        let repository = home.join("project");
        body(&Fixture {
            home,
            repository,
            root,
            owned: false,
        });
        return;
    }
    let fixture = fixture(label);
    let temporary = fixture.home.join("AppData").join("Local").join("Temp");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(ROOT_VARIABLE, &fixture.root)
        .env("TEMP", &temporary)
        .env("TMP", &temporary)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn decide(fixture: &Fixture, command: &str) -> guard_contracts::PreToolResultV1 {
    let controls = git_helper_fixture::github_controls("default");
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        fixture.home.to_str(),
        fixture.repository.to_str(),
    )
}

const SCRATCH_WRITES: &[&str] = &[
    "git diff --output=/tmp/hg-fixture-diff.patch && wc -l /tmp/hg-fixture-diff.patch",
    "git log -p -2 --output=/tmp/hg-fixture-log.txt; tail -3 /tmp/hg-fixture-log.txt",
    "git diff > /tmp/hg-fixture-diff.patch && wc -l /tmp/hg-fixture-diff.patch",
    "git diff --stat 2>&1 | tee /tmp/hg-fixture-stat.txt",
    "git log --oneline -3 > /tmp/hg-fixture-log.txt; tail -3 /tmp/hg-fixture-log.txt",
];

#[test]
fn a_git_read_saved_to_a_scratch_file_keeps_its_proof() {
    with_profile_temp(
        "saved",
        "a_git_read_saved_to_a_scratch_file_keeps_its_proof",
        |fixture| {
            let refused: Vec<String> = SCRATCH_WRITES
                .iter()
                .map(|command| (command, decide(fixture, command)))
                .filter(|(_, result)| result.decision != "allow")
                .map(|(command, result)| {
                    format!("{command}: {} {}", result.reason_code, result.reason)
                })
                .collect();
            assert!(refused.is_empty(), "{refused:#?}");
        },
    );
}

#[test]
fn a_scratch_write_that_leaves_the_temporary_folder_keeps_the_review() {
    with_profile_temp(
        "escape",
        "a_scratch_write_that_leaves_the_temporary_folder_keeps_the_review",
        |fixture| {
            for command in [
                "git diff > /tmp/../hg-fixture-diff.patch",
                "git diff --output=/tmp/../hg-fixture-diff.patch",
                "git log --oneline -3 > /tmp/.bashrc",
                "echo checked > /tmp/hg-fixture-hook.exe && git status --short",
            ] {
                let result = decide(fixture, command);
                assert_ne!(
                    result.decision, "allow",
                    "{command}: {}",
                    result.reason_code
                );
            }
        },
    );
}

#[test]
fn a_temporary_folder_away_from_the_profile_keeps_the_review() {
    // This process's TEMP is not the fixture profile's folder, so `/tmp` is
    // not the folder the proof would check and the write keeps its review.
    let fixture = fixture("elsewhere");
    for command in [
        "git diff > /tmp/hg-fixture-diff.patch && wc -l /tmp/hg-fixture-diff.patch",
        "git diff --output=/tmp/hg-fixture-diff.patch",
    ] {
        let result = decide(&fixture, command);
        assert_ne!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}
