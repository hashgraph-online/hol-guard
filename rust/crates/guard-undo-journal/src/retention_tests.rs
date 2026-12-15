use std::time::Duration;

use super::{expire_at, Retention};
use crate::record::{Origin, Prior};
use crate::store::Journal;

fn call(journal: &Journal, session: &str) -> String {
    let mut writer = journal
        .begin(session, &std::env::temp_dir(), Origin::Run)
        .unwrap();
    writer.keep(b"notes.txt", Prior::Absent);
    writer.commit().unwrap().unwrap()
}

#[test]
fn calls_past_the_age_limit_expire() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    call(&journal, "old");
    let later = crate::store::now_secs() + 15 * 24 * 60 * 60;
    let expired = expire_at(&journal, Retention::default(), later).unwrap();
    assert_eq!(expired.calls, 1);
    assert!(journal.sessions().unwrap().is_empty());
}

#[test]
fn calls_inside_the_limits_stay() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    call(&journal, "fresh");
    let expired = expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert_eq!(expired.calls, 0);
    assert_eq!(journal.sessions().unwrap().len(), 1);
}

#[test]
fn over_the_size_limit_the_oldest_session_goes_first() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("big"), vec![0u8; 100]).unwrap();
    let journal = Journal::open(home.path()).unwrap();
    for session in ["first", "second"] {
        let mut writer = journal.begin(session, root.path(), Origin::Run).unwrap();
        let named = [crate::capture::Named {
            path: b"big".to_vec(),
            depth: crate::capture::Depth::Entry,
        }];
        crate::capture::keep_named(&mut writer, &named, crate::Budget::default()).unwrap();
        writer.commit().unwrap();
    }
    let retention = Retention {
        max_bytes: 150,
        max_age: Duration::from_secs(3600),
        ..Retention::default()
    };
    expire_at(&journal, retention, crate::store::now_secs()).unwrap();
    let sessions = journal.sessions().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].digest, Journal::session_digest("second"));
}

#[test]
fn expiry_waits_while_a_run_or_a_restore_holds_a_pin() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    call(&journal, "pinned");
    let later = crate::store::now_secs() + 15 * 24 * 60 * 60;
    let pin = journal.pin().unwrap();
    let expired = expire_at(&journal, Retention::default(), later).unwrap();
    assert_eq!(expired.calls, 0);
    assert_eq!(journal.sessions().unwrap().len(), 1);
    drop(pin);
    let expired = expire_at(&journal, Retention::default(), later).unwrap();
    assert_eq!(expired.calls, 1);
}

#[test]
fn staging_a_dead_writer_left_is_swept() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let session = journal.sessions_dir().join(Journal::session_digest("dead"));
    let staging = session.join(".staging-00000000000000000001-0a0b0c0d");
    std::fs::create_dir_all(staging.join("blobs")).unwrap();
    std::fs::write(staging.join("blobs/0"), vec![0u8; 64]).unwrap();
    expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert!(!staging.exists());
    assert!(!session.exists());
}

#[test]
fn the_records_of_one_group_expire_together() {
    let home = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let root = std::env::temp_dir();
    for (session, age) in [("restore", 0), ("restore", 10), ("other", 0)] {
        let mut writer = journal.begin(session, &root, Origin::Run).unwrap();
        if session == "restore" {
            writer.set_group("group-a");
        }
        writer.backdate(age);
        writer.keep(b"notes.txt", Prior::Absent);
        writer.commit().unwrap().unwrap();
    }
    // The cutoff falls between the group's two members.
    let now = crate::store::now_secs();
    let retention = Retention {
        max_age: Duration::from_secs(5),
        ..Retention::default()
    };
    let expired = expire_at(&journal, retention, now).unwrap();
    assert_eq!(expired.calls, 2);
    let sessions = journal.sessions().unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].digest, Journal::session_digest("other"));
}
