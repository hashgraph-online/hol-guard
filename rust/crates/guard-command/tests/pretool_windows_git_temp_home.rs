#![cfg(windows)]
//! Git Bash on Windows keeps its temporary folder at `/tmp` and spells the
//! home folder `$HOME`. Both reach the same checks as on macOS and Linux, so
//! a Git read that follows a scratch-file clean-up, a scratch-file probe or a
//! `cd $HOME/...` keeps its own configuration proof instead of falling to the
//! execution-context review.

use crate::git_helper_fixture as fixture;
use fixture::{canonical_spelling, evaluate_pre_tool_envelope_with_context, github_controls};
use serde_json::json;
use std::path::{Path, PathBuf};

struct Fixture {
    home: PathBuf,
    repository: PathBuf,
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Git Bash mounts `/tmp` on this process's `TEMP`, so the fixture home's
/// `AppData\Local\Temp` is a junction to that folder: the word reaches the
/// profile mapping only when both name the same directory.
fn fixture(label: &str) -> Fixture {
    fixture_with_temp(label, true)
}

fn fixture_with_temp(label: &str, linked_temp: bool) -> Fixture {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-windows-git-temp-home-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let repository = home.join("project");
    std::fs::create_dir_all(repository.join("src")).unwrap();
    if linked_temp {
        let local = home.join("AppData").join("Local");
        std::fs::create_dir_all(&local).unwrap();
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(local.join("Temp"))
            .arg(std::env::temp_dir())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "junction to the process temporary folder");
    } else {
        std::fs::create_dir_all(home.join("AppData/Local/Temp")).unwrap();
    }
    std::fs::write(home.join(".gitconfig"), "").unwrap();
    let home = canonical_spelling(&home);
    let repository = canonical_spelling(&repository);
    fixture::git(&home, &repository, &["init", "--quiet"]);
    fixture::git(&home, &repository, &["config", "user.name", "Fixture"]);
    fixture::git(
        &home,
        &repository,
        &["config", "user.email", "fixture@example.invalid"],
    );
    std::fs::write(repository.join("src/a.ts"), "export {};\n").unwrap();
    fixture::git(&home, &repository, &["add", "-A"]);
    fixture::git(&home, &repository, &["commit", "--quiet", "-m", "base"]);
    Fixture {
        home,
        repository,
        root,
    }
}

fn decide(fixture: &Fixture, command: &str) -> guard_contracts::PreToolResultV1 {
    decide_in(fixture, &fixture.repository, command)
}

fn decide_in(fixture: &Fixture, cwd: &Path, command: &str) -> guard_contracts::PreToolResultV1 {
    let controls = github_controls("default");
    evaluate_pre_tool_envelope_with_context(
        "omp",
        "PreToolUse",
        &json!({"tool_name":"bash", "tool_input":{"command":command}}),
        Some(&controls),
        None,
        fixture.home.to_str(),
        cwd.to_str(),
    )
}

#[test]
fn a_scratch_clean_up_before_a_git_read_keeps_its_proof() {
    let fixture = fixture("rm");
    for command in [
        "rm -f /tmp/hg-gate-absent-scratch-output.log; git log --oneline -1",
        "rm -f /tmp/hg-gate-absent-scratch-output.log 2>/dev/null && git status --short",
    ] {
        let result = decide(&fixture, command);
        assert_eq!(
            result.decision, "allow",
            "{command}: {}",
            result.reason_code
        );
    }
}

#[test]
fn a_clean_up_of_a_file_holding_configuration_keeps_the_review() {
    let fixture = fixture("rm-config");
    let name = format!("guard-fixture-{}-extra.conf", std::process::id());
    let written = std::env::temp_dir().join(&name);
    std::fs::write(&written, "[pager]\n\tlog = false\n").unwrap();
    let command = format!("rm -f /tmp/{name}; git log --oneline -1");
    let result = decide(&fixture, &command);
    let _ = std::fs::remove_file(&written);
    assert_ne!(result.decision, "allow", "{}", result.reason_code);
}

#[test]
fn a_temporary_folder_away_from_the_profile_keeps_the_review() {
    // TEMP names a different folder from the profile's, so `/tmp` is not the
    // folder the screens would check and the word keeps its review.
    let fixture = fixture_with_temp("rm-elsewhere", false);
    let result = decide(
        &fixture,
        "rm -f /tmp/hg-gate-absent-scratch-output.log; git log --oneline -1",
    );
    assert_ne!(result.decision, "allow", "{}", result.reason_code);
}

#[test]
fn a_check_for_an_absent_scratch_file_before_a_hop_keeps_its_proof() {
    let fixture = fixture("absent");
    let command = "cat /tmp/hg-gate-absent-build-output.log 2>/dev/null; cd src && git diff --stat";
    let result = decide(&fixture, command);
    assert_eq!(result.decision, "allow", "{}", result.reason_code);
}

#[test]
fn a_cd_through_home_before_a_git_read_keeps_its_proof() {
    let fixture = fixture("home");
    let cwd = fixture.repository.join("src");
    let result = decide_in(&fixture, &cwd, "cd $HOME/project && git status --short");
    assert_eq!(result.decision, "allow", "{}", result.reason_code);
}
