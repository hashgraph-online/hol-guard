//! Windows readings of a `gh --body-file /tmp/...` operand: Git Bash hands
//! `gh.exe` the profile temporary directory, a shell that passes argv
//! through unchanged hands it `<drive>:\tmp`. Every file `gh` could open must
//! pass the body checks.

use super::{
    body_file_text, candidate_paths, checked_candidates, stable_candidate, tmp_candidates,
    tmp_root_unknown,
};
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
    let mut root = prefix.as_os_str().to_os_string();
    root.push(r"\tmp");
    PathBuf::from(root)
}

fn grant_authenticated_users_modify(path: &Path) {
    let status = Command::new("icacls")
        .arg(path)
        .args(["/grant", "*S-1-5-11:(M)"])
        .status()
        .unwrap();
    assert!(status.success());
}

/// The access list Python's `mkdir(mode=0o700)` leaves on Windows: OWNER
/// RIGHTS, LocalSystem and Administrators with full control. A Gauntlet or
/// agent home made that way has no entry for the user by name.
fn grant_python_mkdir_entries(path: &Path) {
    let status = Command::new("icacls")
        .arg(path)
        .args([
            "/grant",
            "*S-1-3-4:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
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
fn one_named_file_is_refused_because_no_reading_is_ruled_out() {
    let fixture = Fixture::new();
    let cwd = fixture.work.as_path();
    let operand = Path::new("/tmp/pr-body.md");
    assert_eq!(tmp_candidates(cwd, operand, "pr-body.md", []), None);
    // A root that spells the same file as the drive `tmp` adds nothing.
    let same = cwd.join(operand).parent().unwrap().to_path_buf();
    assert_eq!(tmp_candidates(cwd, operand, "pr-body.md", [same]), None);
    let both = tmp_candidates(
        cwd,
        operand,
        "pr-body.md",
        [fixture.profile_temp(), fixture.profile_temp()],
    )
    .unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(
        tmp_candidates(cwd, operand, "pr-body.md", [PathBuf::from("temp")]),
        None
    );
}

#[test]
fn an_unknown_shell_keeps_a_tmp_operand_in_review() {
    assert!(tmp_root_unknown("/tmp/pr-body.md", None, &[]));
    assert!(!tmp_root_unknown("C:/work/pr-body.md", None, &[]));
    assert!(!tmp_root_unknown("pr-body.md", None, &[]));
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
    assert!(guard_runtime_windows_process::create_owner_only_directory(&other).unwrap());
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
    assert_eq!(
        fixture.read(profile.to_str().unwrap()).as_deref(),
        Some(BODY)
    );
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
fn missing_folders_below_a_closed_directory_stay_absent() {
    // A Gauntlet or agent home may have no `AppData\Local\Temp` yet: only
    // the user and administrators can create it below a closed directory.
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    let missing_parent = alternate
        .parent()
        .unwrap()
        .join("missing")
        .join("deeper")
        .join("body.md");
    assert!(stable_candidate(&missing_parent, false));
    assert!(!stable_candidate(&missing_parent, true));
    assert_eq!(
        read_alternatives(&fixture, &profile, &missing_parent).as_deref(),
        Some(BODY)
    );
}

#[test]
fn missing_folders_below_an_open_directory_are_reviewed() {
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    grant_authenticated_users_modify(alternate.parent().unwrap());
    let missing_parent = alternate.parent().unwrap().join("missing").join("body.md");
    assert!(!stable_candidate(&missing_parent, false));
    assert_eq!(read_alternatives(&fixture, &profile, &missing_parent), None);
}

#[test]
fn an_owner_rights_entry_keeps_a_directory_a_closed_anchor() {
    // The access list a Python `mkdir` leaves has OWNER RIGHTS, not the user,
    // with full control. OWNER RIGHTS grants its rights to the owner, which
    // is already required to be trusted, so it must not open the directory.
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    let directory = alternate.parent().unwrap();
    grant_python_mkdir_entries(directory);
    assert!(guard_runtime_windows_process::closed_to_replacement(
        directory
    ));
    let missing = directory.join("missing").join("body.md");
    assert!(stable_candidate(&missing, false));
    assert_eq!(
        read_alternatives(&fixture, &profile, &missing).as_deref(),
        Some(BODY)
    );
    std::fs::write(&alternate, BODY).unwrap();
    assert!(stable_candidate(&alternate, true));
    assert_eq!(
        read_alternatives(&fixture, &profile, &alternate).as_deref(),
        Some(BODY)
    );
}

#[test]
fn an_owner_rights_entry_does_not_hide_another_account_that_can_replace() {
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    let directory = alternate.parent().unwrap();
    grant_python_mkdir_entries(directory);
    grant_authenticated_users_modify(directory);
    assert!(!guard_runtime_windows_process::closed_to_replacement(
        directory
    ));
    let missing = directory.join("missing").join("body.md");
    assert!(!stable_candidate(&missing, false));
    assert_eq!(read_alternatives(&fixture, &profile, &missing), None);
}

#[test]
fn a_reparse_point_above_the_anchor_is_never_stable() {
    // A junction to a closed directory still lets the link be replaced, and
    // the body file named through it, between the check and `gh`.
    let fixture = Fixture::new();
    let (profile, alternate) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    let directory = alternate.parent().unwrap().to_path_buf();
    grant_python_mkdir_entries(&directory);
    let link = fixture.profile_temp().join("link");
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&directory)
        .status()
        .unwrap();
    assert!(status.success());
    let through_link = link.join("missing").join("body.md");
    assert!(!stable_candidate(&through_link, false));
    assert_eq!(read_alternatives(&fixture, &profile, &through_link), None);
    std::fs::remove_dir(&link).unwrap();
}

#[test]
fn a_missing_drive_tmp_below_an_open_drive_root_is_reviewed() {
    // Every signed-in user may create folders in a default drive root, so a
    // missing `<drive>:\tmp` there could appear, holding another body, before
    // `gh` runs. Only checked when the drive has no `tmp` and its root is
    // open, so the test never touches the machine's shared folder.
    let fixture = Fixture::new();
    let drive_tmp = drive_tmp(&fixture.work);
    let drive_root = drive_tmp.parent().unwrap();
    if drive_tmp.exists() || guard_runtime_windows_process::writable_only_by_trusted(drive_root) {
        return;
    }
    let (profile, _) = alternatives(&fixture);
    std::fs::write(&profile, BODY).unwrap();
    let missing = drive_tmp.join("body.md");
    assert!(!stable_candidate(&missing, false));
    assert_eq!(read_alternatives(&fixture, &profile, &missing), None);
}

#[test]
fn a_drive_root_open_to_other_users_is_not_a_closed_anchor() {
    // The rule behind the previous test, checked on the real drive root
    // whether or not the machine has a `<drive>:\tmp`: a directory below a
    // default root that does not exist yet is never stable.
    let fixture = Fixture::new();
    let drive_root = drive_tmp(&fixture.work).parent().unwrap().to_path_buf();
    if guard_runtime_windows_process::writable_only_by_trusted(&drive_root) {
        return;
    }
    let missing = drive_root
        .join(format!("hg-missing-{}", std::process::id()))
        .join("body.md");
    assert!(!missing.parent().unwrap().exists());
    assert!(!stable_candidate(&missing, false));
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
