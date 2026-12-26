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

#[test]
fn interrupted_retirement_is_hidden_and_the_next_sweep_finishes_it() {
    use crate::retention::{expire_at, Retention};
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let digest = Journal::session_digest("session");
    let mut writer = journal.begin("session", root.path(), Origin::Run).unwrap();
    writer.set_group("expiring");
    writer.keep(b"old.txt", Prior::Absent);
    let old = writer.commit().unwrap().unwrap();
    let mut member = journal.begin("session", root.path(), Origin::Run).unwrap();
    member.set_group("expiring");
    member.keep(b"other-old.txt", Prior::Absent);
    let member_id = member.commit().unwrap().unwrap();
    let mut kept = journal.begin("session", root.path(), Origin::Run).unwrap();
    kept.set_group("kept");
    kept.keep(b"kept.txt", Prior::Absent);
    let kept_id = kept.commit().unwrap().unwrap();
    let public = journal.sessions_dir().join(&digest).join(&old);
    let sweep = journal.try_sweep().unwrap().unwrap();
    journal.expire_group(&sweep, "expiring").unwrap();
    let retired = super::mark_retired(&public).unwrap();
    assert!(!public.exists());
    fs::File::open(public.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    // Simulate interruption after deleting record.json, before the retired
    // directory is removed. The surviving group member remains unpublished
    // to readers; unrelated strict restore can still inventory its session.
    fs::remove_file(retired.join("record.json")).unwrap();
    drop(sweep);
    assert!(journal.find_call_for_restore(&old).unwrap().is_none());
    assert!(journal.find_call_for_restore(&member_id).unwrap().is_none());
    assert_eq!(journal.calls_for_restore(&digest).unwrap()[0].call, kept_id);
    assert_eq!(journal.calls_for_restore(&digest).unwrap().len(), 1);
    let expired = expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert_eq!(expired.calls, 1);
    assert!(!retired.exists());
    assert!(!journal
        .sessions_dir()
        .join(&digest)
        .join(member_id)
        .exists());
    assert!(journal.expired_groups().unwrap().is_empty());
    assert_eq!(journal.calls_for_restore(&digest).unwrap()[0].call, kept_id);
}

#[test]
fn a_sweep_cleans_only_explicit_retirements_not_unknown_published_records() {
    use crate::retention::{expire_at, Retention};
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let digest = Journal::session_digest("session");
    let mut writer = journal.begin("session", root.path(), Origin::Run).unwrap();
    writer.keep(b"unknown.txt", Prior::Absent);
    let unknown = writer.commit().unwrap().unwrap();
    let public = journal.sessions_dir().join(&digest).join(unknown);
    fs::remove_file(public.join("record.json")).unwrap();
    let retired = journal
        .sessions_dir()
        .join(&digest)
        .join(".retired-00000000000000000001-0a0b0c0d");
    fs::create_dir_all(retired.join("blobs")).unwrap();
    fs::write(retired.join("blobs/0"), b"retired").unwrap();
    expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert!(!retired.exists());
    assert!(public.exists());
    assert!(journal.calls_for_restore(&digest).is_err());
}

#[test]
fn a_retirement_name_collision_preserves_the_published_record() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let digest = Journal::session_digest("session");
    let mut writer = journal.begin("session", root.path(), Origin::Run).unwrap();
    writer.keep(b"kept.txt", Prior::Absent);
    let call = writer.commit().unwrap().unwrap();
    let session = journal.sessions_dir().join(&digest);
    let retired = session.join(format!(".retired-{call}"));
    fs::create_dir_all(&retired).unwrap();
    fs::write(retired.join("sentinel"), b"already here").unwrap();
    let sweep = journal.try_sweep().unwrap().unwrap();
    assert!(journal.remove_call(&digest, &call).is_err());
    drop(sweep);
    assert!(journal.find_call_for_restore(&call).unwrap().is_some());
    assert_eq!(fs::read(retired.join("sentinel")).unwrap(), b"already here");
}
