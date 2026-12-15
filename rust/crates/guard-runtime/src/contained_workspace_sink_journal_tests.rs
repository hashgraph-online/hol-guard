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

#[test]
fn restoring_one_record_of_a_command_restores_every_root_it_changed() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let shared = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("notes.txt"), b"old notes").unwrap();
    fs::create_dir_all(shared.path().join("refs/heads")).unwrap();
    fs::write(shared.path().join("refs/heads/main"), b"old ref").unwrap();
    let keeper = Keeper::open(home.path(), "session-f").unwrap();
    keeper
        .keep_overlay(workspace.path(), &[change("notes.txt", true)], NOT_APPLIED)
        .unwrap();
    keeper
        .keep_overlay(
            shared.path(),
            &[change("refs/heads/main", true)],
            NOT_APPLIED,
        )
        .unwrap();
    fs::write(workspace.path().join("notes.txt"), b"new notes").unwrap();
    fs::write(shared.path().join("refs/heads/main"), b"new ref").unwrap();

    let journal = Journal::open(home.path()).unwrap();
    let session = journal.sessions().unwrap().remove(0);
    assert_eq!(session.calls.len(), 2);
    let first = session.calls[0].call.clone();
    restore(&journal, &Selection::Call(first), Budget::default()).unwrap();
    assert_eq!(
        fs::read(workspace.path().join("notes.txt")).unwrap(),
        b"old notes"
    );
    assert_eq!(
        fs::read(shared.path().join("refs/heads/main")).unwrap(),
        b"old ref"
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn an_in_place_run_in_a_linked_worktree_keeps_the_shared_git_changes() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let checkout = tempfile::tempdir().unwrap();
    let common = checkout.path().canonicalize().unwrap().join(".git");
    let admin = common.join("worktrees/feature");
    fs::create_dir_all(common.join("refs/heads")).unwrap();
    fs::write(common.join("refs/heads/feature"), b"old ref").unwrap();
    fs::write(common.join("config"), b"[core]\n").unwrap();
    fs::create_dir_all(&admin).unwrap();
    fs::write(admin.join("index"), b"old index").unwrap();
    let linked = serde_json::json!({"common": common, "admin": admin});
    let keeper = Keeper::open(home.path(), "session-g").unwrap();
    around(Some(&keeper), workspace.path(), &linked, || {
        fs::write(common.join("refs/heads/feature"), b"new ref").unwrap();
        fs::write(admin.join("index"), b"new index").unwrap();
        fs::write(workspace.path().join("notes.txt"), b"new").unwrap();
        Ok(())
    })
    .unwrap();

    let journal = Journal::open(home.path()).unwrap();
    let session = journal.sessions().unwrap().remove(0);
    assert_eq!(session.calls.len(), 2);
    let any = session.calls[0].call.clone();
    restore(&journal, &Selection::Call(any), Budget::default()).unwrap();
    assert_eq!(
        fs::read(common.join("refs/heads/feature")).unwrap(),
        b"old ref"
    );
    assert_eq!(fs::read(admin.join("index")).unwrap(), b"old index");
    assert!(!workspace.path().join("notes.txt").exists());
}
