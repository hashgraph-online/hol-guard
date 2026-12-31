//! Exercise the real existing quarantine-stage owner on synthetic storage.

use super::recovery_parity_tests::{assert_equivalent, GENERATED};
use rusqlite::Connection;

#[test]
fn actual_quarantine_stage_matches_generated_seed_and_returns_one_database() {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join("sqlite-recovery-test");
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("guard.db");
    crate::sqlite_store_probe::stage_recovery_for_test(home.path(), &path).unwrap();
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
    let native =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let generated = Connection::open_in_memory().unwrap();
    generated.execute_batch(GENERATED).unwrap();
    assert_equivalent(&generated, &native, false);
    assert_eq!(
        native
            .pragma_query_value(None, "auto_vacuum", |row| row.get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert_eq!(
        native
            .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))
            .unwrap(),
        "delete"
    );
    assert!(!native
        .prepare("pragma foreign_key_check")
        .unwrap()
        .exists([])
        .unwrap());
    assert!(native.is_autocommit());
    let wrong_clock = native.prepare(
        "select applied_at from schema_migrations where length(applied_at) != 29 or substr(applied_at, 24) != '+00:00' union all select updated_at from sync_state where length(updated_at) != 29 or substr(updated_at, 24) != '+00:00' union all select created_at from guard_devices where length(created_at) != 29 or substr(created_at, 24) != '+00:00' or length(updated_at) != 29 or substr(updated_at, 24) != '+00:00'"
    ).unwrap().exists([]).unwrap();
    assert!(!wrong_clock);
    native.close().unwrap();
}

#[test]
fn evidence_recovery_stage_keeps_existing_generated_schema() {
    let home = tempfile::tempdir().unwrap();
    let directory = home.path().join("sqlite-recovery-evidence");
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("guard.db");
    crate::sqlite_store_probe::stage_generated_evidence_for_test(home.path(), &path).unwrap();
    assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
    let evidence =
        Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let generated = Connection::open_in_memory().unwrap();
    generated.execute_batch(GENERATED).unwrap();
    assert_equivalent(&generated, &evidence, false);
    evidence.close().unwrap();
}
