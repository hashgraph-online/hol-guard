use std::time::Duration;

use super::{expire_at, Retention};
use crate::record::{Origin, Prior};
use crate::store::Journal;

fn call(journal: &Journal, session: &str) -> String {
    let mut writer = journal
        .begin(session, std::path::Path::new("/work/example"), Origin::Run)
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
        crate::capture::keep_named(&mut writer, root.path(), &named, crate::Budget::default())
            .unwrap();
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
