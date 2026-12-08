//! Windows readings of a `gh --body-file /tmp/...` operand: Git Bash hands
//! `gh.exe` the profile temporary directory, a shell that passes argv
//! through unchanged hands it `<drive>:\tmp`. Every file `gh` could open must
//! pass the body checks.

use super::{body_file_text, candidate_paths, checked_candidates, stable_candidate};
use crate::pretool::PathContext;
use std::path::{Path, PathBuf};
use std::process::Command;

const BODY: &str = "Adds the release notes for the next build.\n";

struct Fixture {
    _base: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        // A hook reports a plain drive path, not the `\\?\` form
        // `canonicalize` returns.
        let base = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(base.path()).unwrap();
        let plain = PathBuf::from(canonical.to_str().unwrap().trim_start_matches(r"\\?\"));
        let home = plain.join("home");
        let work = plain.join("work");
        std::fs::create_dir_all(home.join("AppData").join("Local")).unwrap();
        guard_runtime_windows_process::create_owner_only_directory(
            &home.join("AppData").join("Local").join("Temp"),
        )
        .unwrap();
        std::fs::create_dir_all(&work).unwrap();
        Self {
            _base: base,
            home,
            work,
            root: canonical.join("work"),
        }
    }

    fn profile_temp(&self) -> PathBuf {
        self.home.join("AppData").join("Local").join("Temp")
    }

    fn context(&self) -> PathContext<'_> {
        PathContext {
            home_dir: self.home.to_str(),
            cwd: self.work.to_str(),
            ..PathContext::default()
        }
    }

    fn read(&self, operand: &str) -> Option<String> {
        body_file_text(operand, self.context(), &self.root)
    }
}

fn drive_tmp(work: &Path) -> PathBuf {
    let mut components = work.components();
    let prefix = components.next().unwrap();
    PathBuf::from(prefix.as_os_str()).join("\\").join("tmp")
}

fn grant_authenticated_users_modify(path: &Path) {
    let status = Command::new("icacls")
        .arg(path)
        .args(["/grant", "*S-1-5-11:(M)"])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn a_posix_tmp_operand_names_the_drive_tmp_and_the_profile_temp() {
    let fixture = Fixture::new();
    let candidates = candidate_paths("/tmp/pr-body.md", fixture.context()).unwrap();
    assert_eq!(candidates[0], drive_tmp(&fixture.work).join("pr-body.md"));
    assert_eq!(candidates[1], fixture.profile_temp().join("pr-body.md"));
}

#[test]
fn other_rooted_and_drive_relative_operands_are_refused() {
    let fixture = Fixture::new();
    for operand in [
        "/etc/pr-body.md",
        "/tmp/",
        "/tmpx/pr-body.md",
        "/tmp/../pr-body.md",
        "/tmp/C:pr-body.md",
        "C:pr-body.md",
    ] {
        assert_eq!(
            candidate_paths(operand, fixture.context()),
            None,
            "{operand}"
        );
    }
}

// Test the common candidate evaluator in isolated directories. No test may
// create or delete the machine's shared drive tmp directory.
fn alternatives(fixture: &Fixture) -> (PathBuf, PathBuf) {
    let temporary = fixture.profile_temp();
    let other = temporary.join("alternate");
    assert!(
        guard_runtime_windows_process::create_owner_only_directory(&other).unwrap()
    );
    (temporary.join("body.md"), other.join("body.md"))
}

fn read_alternatives(fixture: &Fixture, first: &Path, second: &Path) -> Option<String> {
    checked_candidates(
        vec![first.to_path_buf(), second.to_path_buf()],
        fixture.context(),
        &fixture.root,
    )
}

#[test]
fn a_file_only_in_the_profile_temp_is_read_with_a_closed_alternative() {
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    assert_eq!(fixture.read(profile.to_str().unwrap()).as_deref(), Some(BODY));
    assert!(stable_candidate(&alternate, false));
    assert_eq!(
        read_alternatives(&fixture, &profile, &alternate).as_deref(),
        Some(BODY)
    );
}

#[test]
fn a_file_in_neither_location_is_reviewed() {
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    assert_eq!(read_alternatives(&fixture, &profile, &alternate), None);
}

#[test]
fn an_absent_alternative_in_an_open_directory_is_reviewed() {
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    grant_authenticated_users_modify(alternate.parent().unwrap());
    assert!(!alternate.exists());
    assert!(!stable_candidate(&alternate, false));
    assert_eq!(read_alternatives(&fixture, &profile, &alternate), None);
}

#[test]
fn an_absent_parent_is_not_proof_of_absence() {
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    let missing_parent = alternate.parent().unwrap().join("missing").join("body.md");
    assert!(!stable_candidate(&missing_parent, false));
    assert_eq!(
        read_alternatives(&fixture, &profile, &missing_parent),
        None
    );
}

#[test]
fn both_locations_must_pass_when_both_hold_the_file() {
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    std::fs::write(&alternate, BODY).unwrap();
    assert_eq!(
        read_alternatives(&fixture, &profile, &alternate).as_deref(),
        Some(BODY)
    );
    std::fs::write(&alternate, "A different body.\n").unwrap();
    assert_eq!(read_alternatives(&fixture, &profile, &alternate), None);
    std::fs::write(&alternate, BODY).unwrap();
    grant_authenticated_users_modify(&alternate);
    assert_eq!(read_alternatives(&fixture, &profile, &alternate), None);
}
