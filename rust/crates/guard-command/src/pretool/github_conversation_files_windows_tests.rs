//! Windows readings of a `gh --body-file /tmp/...` operand: Git Bash hands
//! `gh.exe` the profile temporary directory, a shell that passes argv
//! through unchanged hands it `<drive>:\tmp`. Every file `gh` could open must
//! pass the body checks.

use super::{body_file_text, candidate_paths};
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
        std::fs::create_dir_all(home.join("AppData").join("Local").join("Temp")).unwrap();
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

fn unique_name() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("hg-body-{}-{nanos}.md", std::process::id())
}

fn drive_tmp(work: &Path) -> PathBuf {
    let mut components = work.components();
    let prefix = components.next().unwrap();
    PathBuf::from(prefix.as_os_str()).join("\\").join("tmp")
}

fn closed(path: &Path) -> bool {
    guard_runtime_windows_process::owned_by_current_user(path)
        && guard_runtime_windows_process::writable_only_by_trusted(path)
}

fn grant_authenticated_users_modify(path: &Path) {
    let status = Command::new("icacls")
        .arg(path)
        .args(["/grant", "*S-1-5-11:(M)"])
        .status()
        .unwrap();
    assert!(status.success());
}

/// Runs `check` with a `<drive>:\tmp` only the current user can change, made
/// for the test when the drive has none. An existing folder that is open to
/// other accounts cannot be closed here, so the test only checks it reviews.
fn with_closed_drive_tmp(work: &Path, check: impl FnOnce(&Path)) {
    let directory = drive_tmp(work);
    let created = guard_runtime_windows_process::create_owner_only_directory(&directory).unwrap();
    if closed(&directory) {
        check(&directory);
    } else {
        let fixture = Fixture::new();
        let name = unique_name();
        let file = directory.join(&name);
        std::fs::write(&file, BODY).unwrap();
        let text = fixture.read(&format!("/tmp/{name}"));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(
            text, None,
            "a drive tmp open to other users must stay reviewed"
        );
    }
    if created {
        std::fs::remove_dir(&directory).unwrap();
    }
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
        "C:pr-body.md",
    ] {
        assert_eq!(
            candidate_paths(operand, fixture.context()),
            None,
            "{operand}"
        );
    }
}

#[test]
fn a_file_only_in_the_profile_temp_is_read() {
    let fixture = Fixture::new();
    let name = unique_name();
    std::fs::write(fixture.profile_temp().join(&name), BODY).unwrap();
    assert_eq!(fixture.read(&format!("/tmp/{name}")).as_deref(), Some(BODY));
}

#[test]
fn a_file_in_neither_location_is_reviewed() {
    let fixture = Fixture::new();
    assert_eq!(fixture.read(&format!("/tmp/{}", unique_name())), None);
}

#[test]
fn a_file_only_in_a_closed_drive_tmp_is_read() {
    let fixture = Fixture::new();
    with_closed_drive_tmp(&fixture.work, |directory| {
        let name = unique_name();
        let file = directory.join(&name);
        std::fs::write(&file, BODY).unwrap();
        let text = fixture.read(&format!("/tmp/{name}"));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(text.as_deref(), Some(BODY));
    });
}

#[test]
fn a_drive_tmp_file_other_users_can_modify_is_reviewed() {
    let fixture = Fixture::new();
    with_closed_drive_tmp(&fixture.work, |directory| {
        let name = unique_name();
        let file = directory.join(&name);
        std::fs::write(&file, BODY).unwrap();
        grant_authenticated_users_modify(&file);
        let text = fixture.read(&format!("/tmp/{name}"));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(text, None);
    });
}

#[test]
fn both_locations_must_pass_when_both_hold_the_file() {
    let fixture = Fixture::new();
    with_closed_drive_tmp(&fixture.work, |directory| {
        let name = unique_name();
        let operand = format!("/tmp/{name}");
        let shared = directory.join(&name);
        let profile = fixture.profile_temp().join(&name);
        std::fs::write(&profile, BODY).unwrap();

        std::fs::write(&shared, BODY).unwrap();
        grant_authenticated_users_modify(&shared);
        let open_copy = fixture.read(&operand);
        std::fs::remove_file(&shared).unwrap();

        std::fs::write(&shared, "A different body.\n").unwrap();
        let different_copy = fixture.read(&operand);

        std::fs::write(&shared, BODY).unwrap();
        let same_copy = fixture.read(&operand);
        std::fs::remove_file(&shared).unwrap();

        assert_eq!(open_copy, None, "an open copy in the drive tmp");
        assert_eq!(different_copy, None, "different text in the two locations");
        assert_eq!(same_copy.as_deref(), Some(BODY));
    });
}
