use super::Marks;
use std::os::unix::fs::PermissionsExt;

fn guard_home(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("guard-sink-marks-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    root
}

#[test]
fn marks_are_owner_only_files_side_by_side_and_leave_with_the_run() {
    let home = guard_home("create");
    let marks = Marks::create(&home).unwrap();
    let (marker, sentinel) = (marks.marker.clone(), marks.sentinel.clone());
    assert_ne!(marker, sentinel);
    assert_eq!(marker.parent(), sentinel.parent());
    assert_eq!(marker, std::fs::canonicalize(&marker).unwrap());
    for path in [&marker, &sentinel] {
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", path.display());
    }
    let directory = std::fs::metadata(marker.parent().unwrap()).unwrap();
    assert_eq!(directory.permissions().mode() & 0o777, 0o700);
    // Nothing runs in this run's box, so nothing is ended.
    assert_eq!(marks.check.end_all(), 0);
    drop(marks);
    assert!(!marker.exists() && !sentinel.exists());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_linked_marks_directory_is_refused() {
    let home = guard_home("link");
    let elsewhere = home.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, home.join(super::DIRECTORY)).unwrap();
    assert!(Marks::create(&home).is_none());
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&home);
}
