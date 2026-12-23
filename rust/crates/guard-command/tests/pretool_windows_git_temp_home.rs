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
    owned: bool,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.owned {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

const ROOT_VARIABLE: &str = "GUARD_WINDOWS_GIT_TEMP_FIXTURE_ROOT";

/// A home with a plain `AppData\Local\Temp` folder, as a Windows profile has.
fn fixture(label: &str) -> Fixture {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "guard-windows-git-temp-home-{label}-{}",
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
        owned: true,
    }
}

/// Runs `body` where Git Bash's `/tmp` is the fixture profile's temporary
/// folder, as it is for a user whose `TEMP` is their profile's. `TEMP` and
/// `TMP` are process-wide, so the test runs itself again in a child process
/// with both set, rather than changing them under the other tests.
fn with_profile_temp(label: &str, test: &str, body: fn(&Fixture)) {
    if let Some(root) = std::env::var_os(ROOT_VARIABLE) {
        let root = PathBuf::from(root);
        let home = canonical_spelling(&root.join("home"));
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
        .args([
            &format!("pretool_windows_git_temp_home::{test}"),
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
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
    with_profile_temp(
        "rm",
        "a_scratch_clean_up_before_a_git_read_keeps_its_proof",
        |fixture| {
            for command in [
                "rm -f /tmp/hg-gate-absent-scratch-output.log; git log --oneline -1",
                "rm -f /tmp/hg-gate-absent-scratch-output.log 2>/dev/null && git status --short",
            ] {
                let result = decide(fixture, command);
                assert_eq!(
                    result.decision, "allow",
                    "{command}: {}",
                    result.reason_code
                );
            }
        },
    );
}

#[test]
fn a_clean_up_of_a_file_holding_configuration_keeps_the_review() {
    with_profile_temp(
        "rm-config",
        "a_clean_up_of_a_file_holding_configuration_keeps_the_review",
        |fixture| {
            let name = "guard-fixture-extra.conf";
            let written = fixture
                .home
                .join("AppData")
                .join("Local")
                .join("Temp")
                .join(name);
            std::fs::write(&written, "[pager]\n\tlog = false\n").unwrap();
            let result = decide(fixture, &format!("rm -f /tmp/{name}; git log --oneline -1"));
            assert_ne!(result.decision, "allow", "{}", result.reason_code);
        },
    );
}

#[test]
fn a_temporary_folder_away_from_the_profile_keeps_the_review() {
    // This process's TEMP is not the fixture profile's folder, so `/tmp` is
    // not the folder the screens would check and the word keeps its review.
    let fixture = fixture("rm-elsewhere");
    let result = decide(
        &fixture,
        "rm -f /tmp/hg-gate-absent-scratch-output.log; git log --oneline -1",
    );
    assert_ne!(result.decision, "allow", "{}", result.reason_code);
}

#[test]
fn a_check_for_an_absent_scratch_file_before_a_hop_keeps_its_proof() {
    with_profile_temp(
        "absent",
        "a_check_for_an_absent_scratch_file_before_a_hop_keeps_its_proof",
        |fixture| {
            let command =
                "cat /tmp/hg-gate-absent-build-output.log 2>/dev/null; cd src && git diff --stat";
            let result = decide(fixture, command);
            assert_eq!(result.decision, "allow", "{}", result.reason_code);
        },
    );
}

#[test]
fn a_cd_through_home_before_a_git_read_keeps_its_proof() {
    let fixture = fixture("home");
    let cwd = fixture.repository.join("src");
    let result = decide_in(&fixture, &cwd, "cd $HOME/project && git status --short");
    assert_eq!(result.decision, "allow", "{}", result.reason_code);
}
