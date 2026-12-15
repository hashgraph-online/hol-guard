use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::{restore, Selection};
use crate::record::Origin;
use crate::snapshot::Snapshot;
use crate::store::Journal;
use crate::Budget;

fn workspace() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/lib.rs"), "fn a() {}\n").unwrap();
    fs::set_permissions(
        root.path().join("src/lib.rs"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    fs::write(root.path().join("notes.txt"), "draft\n").unwrap();
    std::os::unix::fs::symlink("notes.txt", root.path().join("latest")).unwrap();
    root
}

fn run(journal: &Journal, session: &str, root: &std::path::Path, change: impl FnOnce()) -> String {
    let writer = journal.begin(session, root, Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, root, Budget::default()).unwrap();
    change();
    snapshot.settle().unwrap().unwrap()
}

#[test]
fn restoring_a_call_brings_back_bytes_modes_and_links() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let base = root.path().to_path_buf();
    let call = run(&journal, "s", root.path(), || {
        fs::remove_dir_all(base.join("src")).unwrap();
        fs::write(base.join("notes.txt"), "overwritten").unwrap();
        fs::remove_file(base.join("latest")).unwrap();
        fs::write(base.join("stray.txt"), "new").unwrap();
    });
    let restored = restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert_eq!(restored.skipped, 0);
    assert_eq!(
        fs::read_to_string(base.join("src/lib.rs")).unwrap(),
        "fn a() {}\n"
    );
    assert_eq!(
        fs::metadata(base.join("src/lib.rs"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(
        fs::read_to_string(base.join("notes.txt")).unwrap(),
        "draft\n"
    );
    assert_eq!(
        fs::read_link(base.join("latest")).unwrap().to_str(),
        Some("notes.txt")
    );
    assert!(!base.join("stray.txt").exists());
}

#[test]
fn a_restore_can_itself_be_undone() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let base = root.path().to_path_buf();
    let call = run(&journal, "s", root.path(), || {
        fs::write(base.join("notes.txt"), "second").unwrap()
    });
    let restored = restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert_eq!(
        fs::read_to_string(base.join("notes.txt")).unwrap(),
        "draft\n"
    );
    restore(
        &journal,
        &Selection::Call(restored.undo.unwrap()),
        Budget::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(base.join("notes.txt")).unwrap(),
        "second"
    );
}

#[test]
fn restoring_a_session_takes_each_path_before_its_first_change() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let base = root.path().to_path_buf();
    run(&journal, "s", root.path(), || {
        fs::write(base.join("notes.txt"), "one").unwrap()
    });
    run(&journal, "s", root.path(), || {
        fs::write(base.join("notes.txt"), "two").unwrap()
    });
    let digest = Journal::session_digest("s");
    restore(&journal, &Selection::Session(digest), Budget::default()).unwrap();
    assert_eq!(
        fs::read_to_string(base.join("notes.txt")).unwrap(),
        "draft\n"
    );
}

#[test]
fn restoring_a_path_undoes_its_last_change_only() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let base = root.path().to_path_buf();
    run(&journal, "s", root.path(), || {
        fs::write(base.join("notes.txt"), "one").unwrap()
    });
    run(&journal, "s", root.path(), || {
        fs::write(base.join("notes.txt"), "two").unwrap();
        fs::write(base.join("src/lib.rs"), "changed").unwrap();
    });
    let selection = Selection::Path {
        root: base.clone(),
        path: b"notes.txt".to_vec(),
    };
    restore(&journal, &selection, Budget::default()).unwrap();
    assert_eq!(fs::read_to_string(base.join("notes.txt")).unwrap(), "one");
    assert_eq!(
        fs::read_to_string(base.join("src/lib.rs")).unwrap(),
        "changed"
    );
}

#[test]
fn restore_does_not_write_through_a_link_the_workspace_grew_since() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let outside = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let base = root.path().to_path_buf();
    let call = run(&journal, "s", root.path(), || {
        fs::remove_dir_all(base.join("src")).unwrap()
    });
    std::os::unix::fs::symlink(outside.path(), base.join("src")).unwrap();
    restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert!(!outside.path().join("lib.rs").exists());
    assert_eq!(
        fs::read_to_string(base.join("src/lib.rs")).unwrap(),
        "fn a() {}\n"
    );
}

#[test]
fn restoring_an_unknown_call_is_an_error() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    assert!(restore(
        &journal,
        &Selection::Call("00000000000000000001-0a0b0c0d".into()),
        Budget::default()
    )
    .is_err());
}

#[test]
fn a_read_only_directory_is_filled_before_its_mode_comes_back() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let base = root.path().to_path_buf();
    let locked = base.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("kept.txt"), "kept\n").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
    let call = run(&journal, "s", root.path(), || {
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(locked.join("kept.txt")).unwrap();
    });
    let restored = restore(&journal, &Selection::Call(call), Budget::default()).unwrap();
    assert_eq!(restored.skipped, 0);
    assert_eq!(
        fs::read_to_string(locked.join("kept.txt")).unwrap(),
        "kept\n"
    );
    let mode = fs::metadata(&locked).unwrap().permissions().mode() & 0o777;
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(mode, 0o555);
}

#[test]
fn restoring_one_path_brings_back_the_directories_above_it() {
    let home = tempfile::tempdir().unwrap();
    let root = workspace();
    let journal = Journal::open(home.path()).unwrap();
    let base = root.path().to_path_buf();
    run(&journal, "s", root.path(), || {
        fs::remove_dir_all(base.join("src")).unwrap();
    });
    let selection = Selection::Path {
        root: base.clone(),
        path: b"src/lib.rs".to_vec(),
    };
    let restored = restore(&journal, &selection, Budget::default()).unwrap();
    assert_eq!(restored.skipped, 0);
    assert_eq!(
        fs::read_to_string(base.join("src/lib.rs")).unwrap(),
        "fn a() {}\n"
    );
}

#[test]
fn undoing_a_restore_puts_every_root_back() {
    let home = tempfile::tempdir().unwrap();
    let (first, second) = (workspace(), workspace());
    let journal = Journal::open(home.path()).unwrap();
    for (root, text) in [(&first, "first run\n"), (&second, "second run\n")] {
        let notes = root.path().join("notes.txt");
        run(&journal, "s", root.path(), || {
            fs::write(&notes, text).unwrap()
        });
    }
    let digest = Journal::session_digest("s");
    let restored = restore(&journal, &Selection::Session(digest), Budget::default()).unwrap();
    for root in [&first, &second] {
        assert_eq!(
            fs::read_to_string(root.path().join("notes.txt")).unwrap(),
            "draft\n"
        );
    }
    let undo = Selection::Call(restored.undo.unwrap());
    restore(&journal, &undo, Budget::default()).unwrap();
    for (root, text) in [(&first, "first run\n"), (&second, "second run\n")] {
        assert_eq!(
            fs::read_to_string(root.path().join("notes.txt")).unwrap(),
            text
        );
    }
}
