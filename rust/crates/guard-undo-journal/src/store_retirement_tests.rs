use std::cell::RefCell;
use std::time::Duration;

use super::*;
use crate::record::{Origin, Prior};
use crate::restore::{restore, Selection};
use crate::retention::{expire_at, Retention};
use crate::snapshot::Snapshot;
use crate::Budget;

#[derive(Default)]
struct Faults {
    sync_calls: usize,
    fail_sync_at: Option<usize>,
    fail_sync_session: Option<PathBuf>,
    fail_rename: bool,
}

thread_local! {
    static FAULTS: RefCell<Faults> = RefCell::new(Faults::default());
}

fn injected() -> io::Error {
    io::Error::other("injected retirement filesystem failure")
}

pub(super) fn before_sync(session: &Path) -> io::Result<()> {
    FAULTS.with(|slot| {
        let mut faults = slot.borrow_mut();
        faults.sync_calls += 1;
        if faults.fail_sync_at == Some(faults.sync_calls)
            || faults.fail_sync_session.as_deref() == Some(session)
        {
            return Err(injected());
        }
        Ok(())
    })
}

pub(super) fn before_rename(_from: &Path, _to: &Path) -> io::Result<()> {
    FAULTS.with(|slot| {
        if slot.borrow().fail_rename {
            Err(injected())
        } else {
            Ok(())
        }
    })
}

fn with_faults<T>(faults: Faults, action: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FAULTS.with(|slot| *slot.borrow_mut() = Faults::default());
        }
    }
    FAULTS.with(|slot| *slot.borrow_mut() = faults);
    let _reset = Reset;
    action()
}

fn fixture() -> (
    tempfile::TempDir,
    tempfile::TempDir,
    Journal,
    Snapshot,
    PathBuf,
) {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("file.txt"), b"kept").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let writer = journal.begin("session", root.path(), Origin::Run).unwrap();
    let snapshot = Snapshot::take(writer, Budget::default()).unwrap();
    let path = journal
        .sessions_dir()
        .join(Journal::session_digest("session"))
        .join(snapshot.call());
    (home, root, journal, snapshot, path)
}

fn record_bytes(path: &Path) -> Vec<u8> {
    fs::read(path.join("record.json")).unwrap()
}

#[test]
fn a_failed_atomic_retirement_keeps_the_full_published_snapshot() {
    let (_home, root, journal, snapshot, public) = fixture();
    let call = snapshot.call().to_owned();
    let before = record_bytes(&public);
    assert!(with_faults(
        Faults {
            fail_rename: true,
            ..Faults::default()
        },
        || snapshot.settle()
    )
    .is_err());
    assert_eq!(record_bytes(&public), before);
    fs::write(root.path().join("file.txt"), b"later edit").unwrap();
    assert_eq!(
        restore(&journal, &Selection::Call(call), Budget::default())
            .unwrap()
            .skipped,
        0
    );
    assert_eq!(fs::read(root.path().join("file.txt")).unwrap(), b"kept");
}

#[test]
fn failed_cleanup_sync_defers_destruction_after_logical_no_change_retirement() {
    let (_home, _root, journal, snapshot, public) = fixture();
    let before = record_bytes(&public);
    let call = snapshot.call().to_owned();
    let retired = public.with_file_name(format!("{RETIRED_PREFIX}{call}"));
    // The atomic rename is the logical retirement; the sync only permits
    // destructive cleanup. A failed sync keeps the complete retired bytes.
    assert_eq!(
        with_faults(
            Faults {
                fail_sync_at: Some(1),
                ..Faults::default()
            },
            || snapshot.settle()
        )
        .unwrap(),
        None
    );
    assert!(!public.exists());
    assert_eq!(record_bytes(&retired), before);
    assert!(journal.find_call_for_restore(&call).unwrap().is_none());
    expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert!(!retired.exists());
}

#[test]
fn expiry_does_not_claim_reclaimed_bytes_when_retirement_sync_fails() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = journal.begin("expired", root.path(), Origin::Run).unwrap();
    writer.set_group("group");
    writer.keep(b"old.txt", Prior::Absent);
    writer.backdate(10);
    let call = writer.commit().unwrap().unwrap();
    let session = journal
        .sessions_dir()
        .join(Journal::session_digest("expired"));
    let retired = session.join(format!("{RETIRED_PREFIX}{call}"));
    let retention = Retention {
        max_age: Duration::from_secs(1),
        ..Retention::default()
    };
    assert!(with_faults(
        Faults {
            fail_sync_session: Some(session),
            ..Faults::default()
        },
        || expire_at(&journal, retention, crate::store::now_secs())
    )
    .is_err());
    assert!(retired.join("record.json").exists());
    assert!(journal
        .expired_groups()
        .unwrap()
        .contains(&crate::expiring::marker("group")));
    expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert!(!retired.exists());
    assert!(journal.expired_groups().unwrap().is_empty());
}

#[test]
fn a_failed_retired_sync_does_not_block_unrelated_expiry_or_forget_group_markers() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut blocked = journal.begin("blocked", root.path(), Origin::Run).unwrap();
    blocked.set_group("expired-group");
    blocked.keep(b"kept.txt", Prior::Absent);
    let call = blocked.commit().unwrap().unwrap();
    let session = journal
        .sessions_dir()
        .join(Journal::session_digest("blocked"));
    let sweep = journal.try_sweep().unwrap().unwrap();
    journal.expire_group(&sweep, "expired-group").unwrap();
    let retired = mark_retired(&session.join(call)).unwrap();
    drop(sweep);
    let mut unrelated = journal
        .begin("unrelated", root.path(), Origin::Run)
        .unwrap();
    unrelated.keep(b"old.txt", Prior::Absent);
    unrelated.backdate(10);
    let id = unrelated.commit().unwrap().unwrap();
    let retention = Retention {
        max_age: Duration::from_secs(1),
        ..Retention::default()
    };
    let expired = with_faults(
        Faults {
            fail_sync_session: Some(session),
            ..Faults::default()
        },
        || expire_at(&journal, retention, crate::store::now_secs()),
    )
    .unwrap();
    assert_eq!(expired.calls, 1);
    assert!(journal.find_call_for_restore(&id).unwrap().is_none());
    assert!(retired.exists());
    assert!(journal
        .expired_groups()
        .unwrap()
        .contains(&crate::expiring::marker("expired-group")));
    expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert!(!retired.exists());
    assert!(journal.expired_groups().unwrap().is_empty());
}

#[test]
fn discard_reports_deferred_cleanup_without_republishing_a_never_run_snapshot() {
    let (_home, _root, journal, snapshot, public) = fixture();
    let before = record_bytes(&public);
    let call = snapshot.call().to_owned();
    let retired = public.with_file_name(format!("{RETIRED_PREFIX}{call}"));
    let error = with_faults(
        Faults {
            fail_sync_at: Some(1),
            ..Faults::default()
        },
        || snapshot.discard(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("still needs cleanup"));
    assert_eq!(record_bytes(&retired), before);
    assert!(!public.exists());
    assert!(journal.find_call_for_restore(&call).unwrap().is_none());
    expire_at(&journal, Retention::default(), crate::store::now_secs()).unwrap();
    assert!(!retired.exists());
}
