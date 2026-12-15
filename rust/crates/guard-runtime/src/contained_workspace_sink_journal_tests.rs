use std::fs;
use std::path::PathBuf;

use guard_command::restricted_pytest::OverlayChange;
use guard_undo_journal::restore::{restore, Selection};
use guard_undo_journal::store::Journal;
use guard_undo_journal::Budget;

use super::*;

fn change(path: &str, whole: bool) -> OverlayChange {
    OverlayChange {
        path: PathBuf::from(path),
        whole,
    }
}

#[test]
fn a_snapshot_keeps_what_the_run_deleted() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::create_dir(workspace.path().join("src")).unwrap();
    fs::write(workspace.path().join("src/lib.txt"), b"kept").unwrap();
    let keeper = Keeper::open(home.path(), "session-a").unwrap();
    let snapshot = keeper.snapshot(workspace.path()).unwrap();
    fs::remove_dir_all(workspace.path().join("src")).unwrap();
    Keeper::settle(snapshot).unwrap();

    let journal = Journal::open(home.path()).unwrap();
    let session = Journal::session_digest("session-a");
    restore(&journal, &Selection::Session(session), Budget::default()).unwrap();
    assert_eq!(
        fs::read(workspace.path().join("src/lib.txt")).unwrap(),
        b"kept"
    );
}

#[test]
fn overlay_paths_are_kept_before_they_are_applied() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::create_dir(workspace.path().join("docs")).unwrap();
    fs::write(workspace.path().join("docs/guide.txt"), b"old").unwrap();
    let keeper = Keeper::open(home.path(), "session-b").unwrap();
    keeper
        .keep_overlay(
            workspace.path(),
            &[change("docs", false), change("docs/guide.txt", true)],
            NOT_APPLIED,
        )
        .unwrap();
    fs::write(workspace.path().join("docs/guide.txt"), b"new").unwrap();

    let journal = Journal::open(home.path()).unwrap();
    let session = Journal::session_digest("session-b");
    restore(&journal, &Selection::Session(session), Budget::default()).unwrap();
    assert_eq!(
        fs::read(workspace.path().join("docs/guide.txt")).unwrap(),
        b"old"
    );
}

#[test]
fn an_empty_overlay_keeps_nothing() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let keeper = Keeper::open(home.path(), "session-c").unwrap();
    keeper
        .keep_overlay(workspace.path(), &[], NOT_APPLIED)
        .unwrap();
    let journal = Journal::open(home.path()).unwrap();
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn a_change_the_journal_cannot_keep_is_held() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let keeper = Keeper::open(home.path(), "session-d").unwrap();
    let failure = keeper
        .keep_overlay(workspace.path(), &[change("../outside", true)], NOT_APPLIED)
        .unwrap_err();
    assert_eq!(failure.reason, UNDO_JOURNAL_HELD);
    assert_eq!(failure.exit_code, 126);
    assert!(!failure.message.contains("outside"));
}

#[test]
fn an_unopenable_journal_holds_the_run() {
    let home = tempfile::tempdir().unwrap();
    // A file where the journal directory belongs.
    fs::write(home.path().join("journal"), b"").unwrap();
    let failure = Keeper::open(home.path(), "session-e").err().unwrap();
    assert_eq!(failure.reason, UNDO_JOURNAL_HELD);
    assert_eq!(failure.message, NOT_RUN);
}
