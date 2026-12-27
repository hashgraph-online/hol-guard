//! The check against a real Seatbelt box: a program renames a folder that
//! holds a link into Git's data, which the box itself cannot refuse.

use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct Boxed {
    _root: tempfile::TempDir,
    work: PathBuf,
    private: PathBuf,
    home: PathBuf,
    guard_home: PathBuf,
}

impl Boxed {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        let folder = |name: &str| {
            let path = base.join(name);
            std::fs::create_dir(&path).unwrap();
            path
        };
        let work = folder("storefront");
        std::fs::create_dir_all(work.join(".git/hooks")).unwrap();
        std::fs::write(work.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::create_dir(work.join("prepared")).unwrap();
        symlink("../elsewhere", work.join("prepared/pre-commit")).unwrap();
        let (private, home, guard_home) = (folder("private"), folder("home"), folder("guard-home"));
        Self {
            private,
            home,
            guard_home,
            work,
            _root: root,
        }
    }

    /// Run `script` in the box, between the two halves of the check.
    fn run(&self, script: &str, while_boxed_done: impl FnOnce()) -> String {
        let begun = super::evaluate(
            "git_data_links_begin",
            &json!({"guard_home": self.guard_home, "workspace": self.work,
                    "linked_git": null, "owner": std::process::id()}),
        )
        .unwrap()["value"]
            .clone();
        let argv = ["/bin/sh", "-c", script];
        let profile = guard_command::restricted_pytest::evaluate_with_deadline(
            "macos_profile",
            &json!({"profile_version": "workspace-contained-v1", "capabilities": [],
                    "home": self.home, "guard_home": self.guard_home,
                    "workspace": self.work, "cwd": self.work, "private_root": self.private,
                    "allowed_executables": [], "read_only_roots": [], "output_roots": [],
                    "exec_roots": [], "write_denials": [], "linked_git": null,
                    "command": argv, "backend_executable": "/usr/bin/sandbox-exec",
                    "search_path": "/usr/bin:/bin",
                    "box_marker": begun["marker"], "box_sentinel": begun["sentinel"]}),
            Instant::now() + Duration::from_secs(30),
        );
        let Value::String(profile) = profile["value"].clone() else {
            panic!("no profile: {profile}");
        };
        let ran = std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(profile)
            .args(argv)
            .current_dir(&self.work)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        while_boxed_done();
        let ended = super::evaluate(
            "git_data_links_settle",
            &json!({"guard_home": self.guard_home, "record": begun["record"],
                    "marker": begun["marker"], "sentinel": begun["sentinel"]}),
        )
        .unwrap();
        ended["value"]["notes"].to_string()
    }
}

fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_symlink())
}

#[test]
fn a_link_a_program_renames_into_git_data_is_moved_out() {
    let boxed = Boxed::new();
    let link = boxed.work.join(".git/shared/pre-commit");

    let said = boxed.run("/bin/mv prepared .git/shared", || {
        assert!(is_link(&link), "the box itself lets the folder move");
    });

    assert!(!is_link(&link), "{said}");
    assert!(said.contains("moved 1 link"), "{said}");
}

#[test]
fn the_box_refuses_a_folder_renamed_into_the_hooks() {
    let boxed = Boxed::new();
    let hooks = boxed.work.join(".git/hooks");

    let said = boxed.run(
        "if /bin/mv prepared .git/hooks/shared; then exit 9; fi",
        || {
            assert_eq!(std::fs::read_dir(&hooks).unwrap().count(), 0);
        },
    );

    assert_eq!(std::fs::read_dir(&hooks).unwrap().count(), 0);
    assert!(is_link(&boxed.work.join("prepared/pre-commit")));
    assert_eq!(said, "[]");
}

#[test]
fn an_ordinary_folder_move_and_git_data_writes_stay_quiet() {
    let boxed = Boxed::new();

    let said = boxed.run(
        "/bin/mv prepared moved && echo note > .git/DESCRIPTION_NOTE",
        || {},
    );

    assert_eq!(said, "[]");
    assert!(is_link(&boxed.work.join("moved/pre-commit")));
}
