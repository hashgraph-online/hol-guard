use std::fs;
use std::path::PathBuf;

use guard_command::restricted_pytest::OverlayChange;
use guard_undo_journal::restore::{restore, Selection};
use guard_undo_journal::store::Journal;
use guard_undo_journal::Budget;

use super::*;

/// Keeps `changes` under `root` and commits the record, as a launch does
/// once every layer is kept.
fn keep(keeper: &Keeper, root: &std::path::Path, changes: &[OverlayChange]) {
    if let Some(writer) = keeper
        .keep_overlay(root, changes, false, NOT_APPLIED)
        .unwrap()
    {
        writer.commit().unwrap();
    }
}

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
    keep(
        &keeper,
        workspace.path(),
        &[change("docs", false), change("docs/guide.txt", true)],
    );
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
    assert!(keeper
        .keep_overlay(workspace.path(), &[], false, NOT_APPLIED)
        .unwrap()
        .is_none());
    let journal = Journal::open(home.path()).unwrap();
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn a_change_the_journal_cannot_keep_is_held() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let keeper = Keeper::open(home.path(), "session-d").unwrap();
    let failure = keeper
        .keep_overlay(
            workspace.path(),
            &[change("../outside", true)],
            false,
            NOT_APPLIED,
        )
        .err()
        .unwrap();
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
    keep(&keeper, workspace.path(), &[change("notes.txt", true)]);
    keep(&keeper, shared.path(), &[change("refs/heads/main", true)]);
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
    let kept = Kept::take(&keeper, workspace.path(), &linked).unwrap();
    fs::write(common.join("refs/heads/feature"), b"new ref").unwrap();
    fs::write(admin.join("index"), b"new index").unwrap();
    fs::write(workspace.path().join("notes.txt"), b"new").unwrap();
    kept.settle().unwrap();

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

#[test]
fn a_record_written_without_a_layer_commit_is_not_offered() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("notes.txt"), b"old").unwrap();
    let keeper = Keeper::open(home.path(), "session-h").unwrap();
    let writer = keeper
        .keep_overlay(
            workspace.path(),
            &[change("notes.txt", true)],
            false,
            NOT_APPLIED,
        )
        .unwrap();
    assert!(writer.is_some());
    // A later layer failed: the earlier one is dropped uncommitted.
    drop(writer);
    let journal = Journal::open(home.path()).unwrap();
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn shared_git_metadata_under_a_cache_named_worktree_is_kept() {
    let home = tempfile::tempdir().unwrap();
    let common = tempfile::tempdir().unwrap();
    let admin = common.path().join("worktrees/node_modules");
    fs::create_dir_all(&admin).unwrap();
    fs::write(admin.join("index"), b"old index").unwrap();
    let keeper = Keeper::open(home.path(), "session-i").unwrap();
    let writer = keeper
        .keep_overlay(
            common.path(),
            &[change("worktrees/node_modules/index", true)],
            true,
            NOT_APPLIED,
        )
        .unwrap()
        .unwrap();
    writer.commit().unwrap();
    fs::write(admin.join("index"), b"new index").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let session = Journal::session_digest("session-i");
    restore(&journal, &Selection::Session(session), Budget::default()).unwrap();
    assert_eq!(fs::read(admin.join("index")).unwrap(), b"old index");
}

#[test]
fn the_keeper_holds_expiry_off_until_it_is_dropped() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("notes.txt"), b"old").unwrap();
    let keeper = Keeper::open(home.path(), "session-j").unwrap();
    keep(&keeper, workspace.path(), &[change("notes.txt", true)]);
    let journal = Journal::open(home.path()).unwrap();
    let everything = guard_undo_journal::retention::Retention {
        max_bytes: 0,
        max_age: std::time::Duration::ZERO,
        ..guard_undo_journal::retention::Retention::default()
    };
    let expired = guard_undo_journal::retention::expire(&journal, everything).unwrap();
    assert_eq!(expired.calls, 0);
    drop(keeper);
    let expired = guard_undo_journal::retention::expire(&journal, everything).unwrap();
    assert_eq!(expired.calls, 1);
}

#[cfg(not(target_os = "linux"))]
#[test]
fn the_copies_of_a_command_that_never_started_are_removed() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("notes.txt"), b"old").unwrap();
    let keeper = Keeper::open(home.path(), "session-n").unwrap();
    let kept = Kept::take(&keeper, workspace.path(), &serde_json::Value::Null).unwrap();
    // An edit the user makes while the command is held stays as it is.
    fs::write(workspace.path().join("notes.txt"), b"mine").unwrap();
    kept.discard();
    let journal = Journal::open(home.path()).unwrap();
    assert!(journal.sessions().unwrap().is_empty());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn a_held_shared_snapshot_discards_the_workspace_snapshot() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("notes.txt"), b"old").unwrap();
    let missing = tempfile::tempdir().unwrap().path().join("gone/.git");
    let linked = serde_json::json!({"common": missing, "admin": missing.join("worktrees/feature")});
    let keeper = Keeper::open(home.path(), "session-k").unwrap();
    let failure = Kept::take(&keeper, workspace.path(), &linked)
        .err()
        .unwrap();
    assert_eq!(failure.reason, UNDO_JOURNAL_HELD);
    let journal = Journal::open(home.path()).unwrap();
    assert!(journal.sessions().unwrap().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn a_sync_record_keeps_only_the_paths_the_sync_wrote() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("written.txt"), b"before").unwrap();
    fs::write(workspace.path().join("left.txt"), b"host").unwrap();
    let keeper = Keeper::open(home.path(), "session-a").unwrap();
    let candidates = [PathBuf::from("written.txt"), PathBuf::from("left.txt")];
    let writer = keep_applied(&keeper, workspace.path(), &candidates).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    // Published before the sync applies anything, so a sync that dies is
    // still undoable.
    assert_eq!(journal.sessions().unwrap()[0].calls[0].entries.len(), 2);
    settle_applied(writer, &[PathBuf::from("written.txt")]).unwrap();
    let entries = &journal.sessions().unwrap()[0].calls[0].entries;
    let paths: Vec<_> = entries
        .iter()
        .map(|kept| guard_undo_journal::record::decode(&kept.path).unwrap())
        .collect();
    assert_eq!(paths, vec![b"written.txt".to_vec()]);
}

#[test]
fn a_padded_session_shares_the_journal_key_of_its_egress_session() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join("lib.txt"), b"kept").unwrap();
    let keeper = Keeper::open(home.path(), "  session-p\t").unwrap();
    let snapshot = keeper.snapshot(workspace.path()).unwrap();
    fs::remove_file(workspace.path().join("lib.txt")).unwrap();
    Keeper::settle(snapshot).unwrap();

    let journal = Journal::open(home.path()).unwrap();
    let session = crate::effects_changes::digest(" session-p ");
    assert_eq!(session, Journal::session_digest("session-p"));
    restore(&journal, &Selection::Session(session), Budget::default()).unwrap();
    assert_eq!(fs::read(workspace.path().join("lib.txt")).unwrap(), b"kept");
}

#[test]
fn a_limit_is_said_in_plain_words_with_a_next_step() {
    for (limit, words) in [
        (Limit::Bytes, "larger than the 1 GB limit"),
        (Limit::Entries, "more than the 100,000 files and folders"),
    ] {
        let failure = held(&JournalError::OverBudget(limit), NOT_APPLIED);
        assert_eq!(failure.reason, UNDO_JOURNAL_HELD);
        assert_eq!(failure.exit_code, 126);
        assert!(failure.message.starts_with(NOT_APPLIED));
        assert!(failure.message.contains(words), "{}", failure.message);
        assert!(failure.message.contains("Ask the user to move or delete"));
    }
}

#[test]
fn the_file_over_the_limit_is_named_in_the_output_and_never_recorded() {
    let error = JournalError::OverBudget(Limit::Bytes);
    let failure = held_naming(&error, NOT_APPLIED, Some(Path::new("data/big.bin")));
    assert!(failure.message.contains("\"data/big.bin\""));
    let recorded = failure.fixed_part.unwrap();
    assert!(!recorded.contains("big"), "{recorded}");
    assert_eq!(recorded, held(&error, NOT_APPLIED).message);
}

#[cfg(target_os = "linux")]
#[test]
fn a_deleted_tree_names_the_one_file_over_the_limit() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    fs::create_dir(workspace.path().join("data")).unwrap();
    fs::write(workspace.path().join("data/small.txt"), b"kept").unwrap();
    let big = fs::File::create(workspace.path().join("data/big.bin")).unwrap();
    big.set_len(Budget::default().bytes + 1).unwrap();
    let keeper = Keeper::open(home.path(), "session-l").unwrap();
    let failure = keeper
        .keep_overlay(
            workspace.path(),
            &[change("data", true)],
            false,
            NOT_APPLIED,
        )
        .err()
        .unwrap();
    assert!(
        failure.message.contains("\"data/big.bin\""),
        "{}",
        failure.message
    );
    assert!(!failure.fixed_part.unwrap().contains("big"));
}

#[test]
fn a_run_that_already_happened_is_not_asked_to_run_again() {
    let failure = held(&JournalError::OverBudget(Limit::Time), NOT_SETTLED);
    assert!(failure.message.starts_with(NOT_SETTLED));
    assert!(!failure.message.contains("run the command"));
}

#[cfg(target_os = "linux")]
#[test]
fn the_recorded_event_of_a_held_run_does_not_name_the_file() {
    use super::super::failure_record::{record_failure, Delivery, Seen};
    use crate::hook_evidence_writer_op::contained_failure::spool;

    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let big = fs::File::create(workspace.path().join("quarterly-ledger.bin")).unwrap();
    big.set_len(Budget::default().bytes + 1).unwrap();
    let keeper = Keeper::open(home.path(), "session-r").unwrap();
    let failure = keeper
        .keep_overlay(
            workspace.path(),
            &[change("quarterly-ledger.bin", true)],
            false,
            NOT_APPLIED,
        )
        .err()
        .unwrap();
    assert!(failure.message.contains("quarterly-ledger"));
    let path = home.path().display().to_string();
    let arguments = [
        ("--harness", "omp"),
        ("--guard-home", path.as_str()),
        ("--workspace", path.as_str()),
        ("--request-file", "unused"),
        ("--request-sha256", "unused"),
        ("--home", path.as_str()),
    ]
    .into_iter()
    .flat_map(|(name, value)| [name.to_owned(), value.to_owned()])
    .collect::<Vec<_>>();
    let arguments = super::super::Arguments::parse(&arguments).unwrap();

    let mut sent = Vec::new();
    record_failure(
        &arguments,
        &mut Seen::default(),
        &failure,
        |_, request, _| {
            sent.extend_from_slice(request);
            Delivery::Unconfirmed
        },
    );
    let sent = String::from_utf8(sent).unwrap();
    assert!(sent.contains(UNDO_JOURNAL_HELD), "{sent}");
    assert!(!sent.contains("quarterly"), "{sent}");
    let mut saved = 0;
    spool::drain(home.path(), |record| {
        saved += 1;
        assert!(!format!("{record:?}").contains("quarterly"));
        true
    });
    assert_eq!(saved, 1);
}
