use std::fs;
use std::os::unix::fs::PermissionsExt;

use guard_undo_journal::store::{new_call_id, Journal};

#[test]
fn a_cleanup_removes_the_copies_runs_moved_aside() {
    let home = tempfile::tempdir().expect("home");
    Journal::open(home.path()).expect("journal");
    let dropped = home.path().join("journal/v1/dropped");
    let copies = dropped.join(new_call_id().expect("id"));
    fs::create_dir_all(copies.join("blobs")).expect("copies");
    // As Guard makes it, whatever the umask here.
    fs::set_permissions(&dropped, fs::Permissions::from_mode(0o700)).expect("mode");
    fs::write(copies.join("blobs/0"), "old").expect("copy");
    assert_eq!(super::remove_copies(home.path()), 0);
    assert!(!copies.exists());
}

#[test]
fn a_cleanup_creates_no_journal() {
    let home = tempfile::tempdir().expect("home");
    assert_eq!(super::remove_copies(home.path()), 1);
    assert_eq!(fs::read_dir(home.path()).expect("home").count(), 0);
}
