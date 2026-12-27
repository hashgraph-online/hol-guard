//! A pinned script launches whatever `TMPDIR`, which holds the sink's private
//! folder, is called. Each case runs in a test process of its own.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::{scratch_script, Fixture};

const CHILD: &str = "ENTRY_RUN_UNDER_TMPDIR";

/// A folder under `base` whose whole path is `length` bytes.
fn padded(base: &Path, length: usize) -> PathBuf {
    let mut path = base.to_path_buf();
    while path.as_os_str().len() < length {
        let room = length - path.as_os_str().len() - 1;
        path = path.join("p".repeat(room.clamp(1, 200)));
    }
    assert_eq!(path.as_os_str().len(), length);
    std::fs::create_dir_all(&path).expect("long folder");
    path
}

#[test]
fn a_pinned_script_launches_whatever_tmpdir_is_called() {
    if std::env::var_os(CHILD).is_some() {
        let fixture = Fixture::new("entry-run-tmpdir", Some("omp"));
        if !fixture.sandboxed() {
            return;
        }
        let (_, command) = scratch_script(&fixture);
        assert_eq!(fixture.run(&command).expect("run"), 0);
        assert_eq!(fixture.written("ran"), "ran\n");
        return;
    }
    let root = tempfile::Builder::new()
        .prefix("tmpdir-")
        .tempdir_in("/tmp")
        .expect("temporary folder");
    let root = std::fs::canonicalize(root.path()).expect("root");
    let spaced = root.join("with space");
    let target = root.join("target");
    let link = root.join("link");
    std::fs::create_dir(&spaced).expect("spaced");
    std::fs::create_dir(&target).expect("target");
    std::os::unix::fs::symlink(&target, &link).expect("link");
    let module = module_path!().split_once("::").expect("module").1;
    let name = format!("{module}::a_pinned_script_launches_whatever_tmpdir_is_called");
    for folder in [
        padded(&root, 70),
        padded(&root.join("a"), 108),
        padded(&root.join("b"), 230),
        spaced,
        link,
    ] {
        let out = Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", &name, "--test-threads", "1"])
            .env("TMPDIR", &folder)
            .env(CHILD, "1")
            .output()
            .expect("child");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && said.contains("1 passed"),
            "{folder:?}\n{said}"
        );
    }
}
