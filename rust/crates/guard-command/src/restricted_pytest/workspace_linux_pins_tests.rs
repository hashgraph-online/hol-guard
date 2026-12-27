use std::path::{Path, PathBuf};

use super::{guarded, Check, Pin, CHECK_IN_BOX, FOLDER_IN_BOX, PIN_CHECK_VERB, SOCKET_IN_BOX};

fn pin(path: &str) -> Pin {
    Pin {
        path: PathBuf::from(path),
        identity: [1, 2, 3, 4],
    }
}

fn check(runtime: &Path, private_root: &Path) -> Check {
    Check {
        runtime: runtime.to_path_buf(),
        socket: private_root.join("pins.sock"),
    }
}

#[test]
fn a_pinned_command_runs_only_behind_the_check() {
    let root = tempfile::tempdir().expect("temporary folder");
    let private = root.path().canonicalize().expect("canonical");
    let runtime = private.join("runtime");
    std::fs::write(&runtime, "").expect("runtime");
    let command = vec!["/bin/true".to_owned()];
    let good = check(&runtime, &private);
    let (mounts, argv) =
        guarded(&[pin("/a b")], Some(&good), &private, command.clone()).expect("guarded");
    assert_eq!(mounts[..2], ["--tmpfs", FOLDER_IN_BOX]);
    assert_eq!(mounts[4], CHECK_IN_BOX);
    assert_eq!(mounts[7], SOCKET_IN_BOX);
    assert_eq!(mounts[8..], ["--remount-ro", FOLDER_IN_BOX]);
    assert_eq!(argv[..3], [CHECK_IN_BOX, PIN_CHECK_VERB, SOCKET_IN_BOX]);
    assert_eq!(argv[3..], ["/a b", "1", "2", "3", "4", "--", "/bin/true"]);
    let (mounts, argv) = guarded(&[], None, &private, command.clone()).expect("no pins");
    assert!(mounts.is_empty());
    assert_eq!(argv, command);
}

#[test]
fn pins_that_cannot_be_checked_refuse_the_launch() {
    let root = tempfile::tempdir().expect("temporary folder");
    let private = root.path().canonicalize().expect("canonical");
    let runtime = private.join("runtime");
    std::fs::write(&runtime, "").expect("runtime");
    let command = || vec!["/bin/true".to_owned()];
    assert!(guarded(&[pin("/a")], None, &private, command()).is_none());
    let elsewhere = check(&runtime, &private.join("inner"));
    assert!(guarded(&[pin("/a")], Some(&elsewhere), &private, command()).is_none());
    let missing = check(&private.join("absent"), &private);
    assert!(guarded(&[pin("/a")], Some(&missing), &private, command()).is_none());
}
