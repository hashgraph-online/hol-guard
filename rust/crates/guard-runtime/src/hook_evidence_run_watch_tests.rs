use std::cell::Cell;

use super::*;

#[test]
fn a_keyed_store_notice_is_recovered_without_a_client_request() {
    let home = tempfile::tempdir().unwrap();
    let home = canonical_home(home.path());
    drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, Duration::ZERO).unwrap());
    let db = home.join("guard.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE fixture (id INTEGER)")
        .unwrap();
    let key = crate::sqlite_store_probe::evidence_store_key(&db)
        .unwrap()
        .unwrap();
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("CREATE TABLE after_error (id INTEGER)")
        .unwrap();
    assert_ne!(
        crate::sqlite_store_probe::evidence_store_key(&db)
            .unwrap()
            .as_deref(),
        Some(key.as_str())
    );
    let signal = super::super::with_writer(&home, "test", |writer| {
        writer
            .fatal
            .record_with_key("native_guard_store_sqlite_io", Some(key));
        writer.fatal.clone()
    })
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while signal.pending().is_some() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(signal.pending().is_none());
}

#[test]
fn a_live_writer_recovers_corruption_with_a_stale_key() {
    let home = tempfile::tempdir().unwrap();
    let home = canonical_home(home.path());
    drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, Duration::ZERO).unwrap());
    let db = home.join("guard.db");
    std::fs::write(&db, b"not a database").unwrap();
    let key = crate::sqlite_store_probe::evidence_store_key(&db)
        .unwrap()
        .unwrap();
    let changed = b"still not a database, same file";
    std::fs::write(&db, changed).unwrap();
    let signal = super::super::with_writer(&home, "test", |writer| {
        writer
            .fatal
            .record_with_key("native_guard_store_sqlite_corrupt", Some(key));
        writer.fatal.clone()
    })
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while signal.pending().is_some() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(signal.pending().is_none());
    let quarantined = std::fs::read_dir(&home)
        .unwrap()
        .map(|entry| entry.unwrap())
        .find(|entry| {
            let name = entry.file_name();
            name.to_string_lossy()
                .strip_prefix("guard.db.corrupt-")
                .is_some_and(crate::store_quarantine_forensics::quarantine_id_is_valid)
        })
        .unwrap();
    assert_eq!(std::fs::read(quarantined.path()).unwrap(), changed);
}

#[test]
fn a_home_with_no_writer_ends_the_watch_without_draining() {
    let home = tempfile::tempdir().unwrap();
    let drained = Cell::new(0);
    assert!(!look(
        home.path(),
        |_| true,
        |_, _| drained.set(drained.get() + 1)
    ));
    assert_eq!(drained.get(), 0);
}

#[test]
fn a_busy_slot_keeps_the_watch_and_leaves_the_run_for_the_next_look() {
    let home = tempfile::tempdir().unwrap();
    let drained = Cell::new(0);
    let kept = super::super::while_slot_busy(home.path(), || {
        look(home.path(), |_| true, |_, _| drained.set(drained.get() + 1))
    });
    assert!(kept);
    assert_eq!(drained.get(), 0);
}

#[test]
fn a_live_writer_drains_only_when_a_run_is_due() {
    let home = tempfile::tempdir().unwrap();
    super::super::with_writer(&canonical_home(home.path()), "test", |_| ()).unwrap();
    let drained = Cell::new(0);
    assert!(look(
        home.path(),
        |_| false,
        |_, _| drained.set(drained.get() + 1)
    ));
    assert_eq!(drained.get(), 0);
    // The writer's own watcher may hold the slot for a moment; a busy slot
    // defers the drain to a later look.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while drained.get() == 0 && std::time::Instant::now() < deadline {
        assert!(look(
            home.path(),
            |_| true,
            |_, _| drained.set(drained.get() + 1)
        ));
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(drained.get(), 1);
}

#[test]
fn a_home_left_without_a_writer_can_be_watched_again() {
    let home = tempfile::tempdir().unwrap();
    let path = canonical_home(home.path());
    watched().lock().unwrap().insert(path.clone());
    assert!(!look(home.path(), |_| false, |_, _| ()));
    assert!(!watched().lock().unwrap().contains(&path));
}
