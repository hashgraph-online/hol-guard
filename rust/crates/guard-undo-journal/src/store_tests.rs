use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::Journal;
use crate::record::is_call_id;
use crate::record::{Origin, Prior};

#[test]
fn the_journal_is_owner_only() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    for dir in ["journal", "journal/v1", "journal/v1/sessions"] {
        let mode = fs::metadata(home.path().join(dir))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "{dir}");
    }
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn a_journal_directory_that_is_a_link_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), home.path().join("journal")).unwrap();
    assert!(Journal::open(home.path()).is_err());
}

#[test]
fn a_call_that_kept_nothing_leaves_nothing() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal
        .begin("session-a", home.path(), Origin::Run)
        .unwrap();
    assert_eq!(writer.commit().unwrap(), None);
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn inaccessible_published_call_reports_cleanup_failure() {
    // A privileged runner can still access an unsearchable directory.
    if nix::unistd::geteuid().as_raw() == 0 {
        return;
    }
    for commit in [true, false] {
        let home = tempfile::tempdir().unwrap();
        let journal = Journal::open(home.path()).unwrap();
        let mut writer = journal
            .begin("session-a", home.path(), Origin::Run)
            .unwrap();
        writer.publish().unwrap();
        let session = journal
            .sessions_dir()
            .join(Journal::session_digest("session-a"));
        fs::set_permissions(&session, fs::Permissions::from_mode(0o600)).unwrap();
        let failed = if commit {
            writer.commit().is_err()
        } else {
            writer.discard().is_err()
        };
        fs::set_permissions(&session, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(failed, "commit={commit}");
    }
}

#[test]
fn an_unfinished_call_is_never_listed() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal
        .begin("session-a", home.path(), Origin::Run)
        .unwrap();
    writer.keep(b"notes.txt", Prior::Absent);
    let staged = journal
        .calls_in(&Journal::session_digest("session-a"))
        .unwrap();
    assert!(staged.is_empty());
    drop(writer);
    let session = home
        .path()
        .join("journal/v1/sessions")
        .join(Journal::session_digest("session-a"));
    assert_eq!(fs::read_dir(session).unwrap().count(), 0);
}

#[test]
fn a_committed_call_is_listed_under_its_session_digest() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal
        .begin("session-a", home.path(), Origin::Run)
        .unwrap();
    writer.keep(b"notes.txt", Prior::Absent);
    let call = writer.commit().unwrap().unwrap();
    assert!(is_call_id(&call));
    let sessions = journal.sessions().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].digest, Journal::session_digest("session-a"));
    assert_ne!(sessions[0].digest, "session-a");
    assert_eq!(sessions[0].calls[0].call, call);
    assert!(journal.find_call(&call).unwrap().is_some());
}

#[test]
fn a_blob_name_that_is_not_a_number_is_refused() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let digest = Journal::session_digest("s");
    assert!(journal
        .blob(&digest, "00000000000000000001-0a0b0c0d", "../x")
        .is_none());
    assert!(journal.blob(&digest, "../x", "0").is_none());
    assert!(journal
        .blob(&digest, "00000000000000000001-0a0b0c0d", "0")
        .is_some());
}

#[test]
fn a_record_read_through_another_path_restores_to_the_named_root() {
    let home = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal
        .begin("session-a", home.path(), Origin::Run)
        .unwrap();
    writer.restore_to(workspace.path()).unwrap();
    assert_eq!(writer.root(), fs::canonicalize(home.path()).unwrap());
    writer.keep(b"notes.txt", Prior::Absent);
    writer.commit().unwrap().unwrap();
    let root = fs::canonicalize(workspace.path()).unwrap();
    let sessions = journal.sessions().unwrap();
    assert_eq!(
        sessions[0].calls[0].root,
        crate::record::encode(root.as_os_str().as_encoded_bytes())
    );
}
