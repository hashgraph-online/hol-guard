use super::*;

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn prepare_sqlite(path: &Path) {
    Connection::open(path)
        .unwrap()
        .execute_batch("CREATE TABLE ready (id INTEGER)")
        .unwrap();
}

#[test]
fn interrupted_sidecar_move_rolls_back_before_a_new_quarantine() {
    use crate::hook_evidence_store_gate::{hold_storage_gate, try_exclusive_storage_gate};

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("guard.db");
    let target = root.join("guard.db.corrupt-fixture");
    let wal = suffixed(&source, "-wal");
    let saved_wal = suffixed(&target, "-wal");
    drop(hold_storage_gate(root, Duration::ZERO).unwrap());
    let gate = try_recovery_storage_gate(root).unwrap();
    fs::write(&source, b"database").unwrap();
    fs::write(&wal, b"sidecar").unwrap();
    MovePlan::from_source(&source, "fixture")
        .unwrap()
        .publish(root)
        .unwrap();
    rename_no_replace(&wal, &saved_wal).unwrap();
    drop(gate);
    assert_eq!(
        hold_storage_gate(root, Duration::ZERO).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(
        try_exclusive_storage_gate(root).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    let gate = try_recovery_storage_gate(root).unwrap();

    assert!(matches!(
        reconcile(root, deadline()).unwrap(),
        Reconciled::Ready
    ));
    assert_eq!(fs::read(wal).unwrap(), b"sidecar");
    assert!(!saved_wal.exists());
    assert!(!root.join(PENDING_FILE).exists());
    drop(gate);
    assert!(hold_storage_gate(root, Duration::ZERO).is_ok());
}

#[test]
fn an_uncommitted_evidence_journal_returns_the_key_for_caller_staging() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let source = root.join("guard.db");
    drop(crate::hook_evidence_store_gate::hold_storage_gate(&root, Duration::ZERO).unwrap());
    let gate = hold_recovery_storage_gate(&root, deadline()).unwrap();
    fs::write(&source, b"corrupt database").unwrap();
    let key = file_key(&source).unwrap().unwrap();
    MovePlan::from_source(&source, "fixture")
        .unwrap()
        .publish(&root)
        .unwrap();
    drop(gate);

    let outcome = super::super::evidence_recovery::recover_evidence_notice(
        &root,
        "native_guard_store_sqlite_corrupt",
        Some(&key),
        true,
        deadline(),
        None,
    )
    .unwrap();
    assert_eq!(outcome["status"], "staging_required");
    assert_eq!(outcome["store_key"], key);
    assert!(!root.join(PENDING_FILE).exists());
    assert_eq!(fs::read(&source).unwrap(), b"corrupt database");
}

#[test]
fn interrupted_committed_move_keeps_the_recovery_source_and_fences_readers() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("guard.db");
    let target = root.join("guard.db.corrupt-fixture");
    let staged = root.join(REPLACEMENT_FILE);
    drop(crate::hook_evidence_store_gate::hold_storage_gate(root, Duration::ZERO).unwrap());
    fs::write(&source, b"database").unwrap();
    fs::write(suffixed(&source, "-wal"), b"sidecar").unwrap();
    fs::write(suffixed(&source, "-journal"), b"rollback journal").unwrap();
    prepare_sqlite(&staged);
    let mut plan = MovePlan::from_source(&source, "fixture").unwrap();
    plan.replacement = file_key(&staged).unwrap();
    plan.salvage = (true, false);
    plan.publish(root).unwrap();
    move_store(&planned_moves(&source, &target).unwrap()).unwrap();

    let Reconciled::Quarantined(plan) = reconcile(root, deadline()).unwrap() else {
        panic!("the original store should remain quarantined");
    };
    assert_eq!(plan.quarantine_id, "fixture");
    assert!(!source.exists());
    assert_eq!(fs::read(&target).unwrap(), b"database");
    assert_eq!(fs::read(suffixed(&target, "-wal")).unwrap(), b"sidecar");
    assert_eq!(
        fs::read(suffixed(&target, "-journal")).unwrap(),
        b"rollback journal"
    );
    assert!(root.join(PENDING_FILE).exists());
    let reply = resume(root, Instant::now()).unwrap().reply;
    assert_eq!(reply["status"], "unproven");
    assert!(root.join(PENDING_FILE).exists());
    assert!(!staged.exists());
    let replacement_key = file_key(&source).unwrap();
    let completed = resume(root, deadline()).unwrap();
    assert_eq!(completed.verified_key, replacement_key);
    let reply = completed.reply;
    assert_eq!(reply["status"], "reinitialized_salvaged");
    assert_eq!(reply["salvage"]["cloud_review"], true);
    assert_eq!(
        bounded_probe(&source, deadline(), Duration::ZERO),
        State::Healthy
    );
    assert!(!suffixed(&source, "-journal").exists());
    assert!(!staged.exists());
    assert!(!root.join(PENDING_FILE).exists());
}

#[test]
fn interrupted_install_recognizes_only_the_recorded_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("guard.db");
    let target = root.join("guard.db.corrupt-fixture");
    let prepared = root.join(REPLACEMENT_FILE);
    fs::write(&source, b"original").unwrap();
    prepare_sqlite(&prepared);
    let mut plan = MovePlan::from_source(&source, "fixture").unwrap();
    plan.replacement = file_key(&prepared).unwrap();
    plan.publish(root).unwrap();
    move_store(&planned_moves(&source, &target).unwrap()).unwrap();
    fs::write(&source, b"unknown").unwrap();

    assert!(reconcile(root, deadline()).is_err());
    assert!(root.join(PENDING_FILE).exists());
    fs::remove_file(&source).unwrap();
    rename_no_replace(&prepared, &source).unwrap();
    fs::create_dir(root.join("guard.db.corrupt-fixture.forensics.json")).unwrap();
    let Reconciled::Installed(plan) = reconcile(root, deadline()).unwrap() else {
        panic!("the recorded replacement should still install");
    };
    let reply = installed(&plan).reply;
    assert_eq!(reply["quarantine_id"], "fixture");
    assert_eq!(reply["forensics_write_failed"], true);
    assert!(!root.join(PENDING_FILE).exists());
    assert_eq!(
        bounded_probe(&source, deadline(), Duration::ZERO),
        State::Healthy
    );
    assert_eq!(fs::read(target).unwrap(), b"original");
}

#[test]
fn unreadable_replacement_does_not_clear_the_recovery_journal() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("guard.db");
    let target = root.join("guard.db.corrupt-fixture");
    let prepared = root.join(REPLACEMENT_FILE);
    drop(crate::hook_evidence_store_gate::hold_storage_gate(root, Duration::ZERO).unwrap());
    fs::write(&source, b"original").unwrap();
    fs::write(&prepared, b"unreadable replacement").unwrap();
    let mut plan = MovePlan::from_source(&source, "fixture").unwrap();
    plan.replacement = file_key(&prepared).unwrap();
    plan.publish(root).unwrap();
    move_store(&planned_moves(&source, &target).unwrap()).unwrap();
    assert_eq!(
        resume(root, deadline()).unwrap().reply["status"],
        "unproven"
    );
    assert_eq!(
        resume(root, deadline()).unwrap().reply["status"],
        "unproven"
    );
    assert!(root.join(PENDING_FILE).exists());
    assert_eq!(fs::read(target).unwrap(), b"original");
}

#[test]
fn an_ordinary_reader_cannot_prevent_recovery_of_an_installed_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("guard.db");
    let target = root.join("guard.db.corrupt-fixture");
    let stage = root.join("sqlite-recovery-fixture");
    fs::create_dir(&stage).unwrap();
    let staged = stage.join("guard.db");
    let connection = Connection::open(&staged).unwrap();
    connection
        .execute_batch("create table ready (id integer)")
        .unwrap();
    drop(connection);
    drop(crate::hook_evidence_store_gate::hold_storage_gate(root, Duration::ZERO).unwrap());
    fs::write(&source, b"original").unwrap();
    let original_key = file_key(&source).unwrap().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut plan = MovePlan::from_source(&source, "fixture").unwrap();
    plan.replacement = Some(publishable_replacement(root, &staged, deadline).unwrap());
    plan.publish(root).unwrap();
    move_store(&planned_moves(&source, &target).unwrap()).unwrap();
    rename_no_replace(&staged, &source).unwrap();
    let reader = Connection::open_with_flags(&source, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mode = reader
        .query_row("pragma journal_mode", [], |row| row.get::<_, String>(0))
        .unwrap();
    assert_eq!(mode, "delete");
    reader
        .query_row("select count(*) from ready", [], |row| row.get::<_, i64>(0))
        .unwrap();
    drop(reader);
    assert!(!suffixed(&source, "-wal").exists());
    assert!(!suffixed(&source, "-shm").exists());

    assert!(super::super::recover_evidence_store(
        root,
        "native_guard_store_sqlite_corrupt",
        &original_key,
        Duration::from_secs(5),
    ));
    assert!(!root.join(PENDING_FILE).exists());
    let reader = Connection::open_with_flags(&source, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let mode = reader
        .query_row("pragma journal_mode", [], |row| row.get::<_, String>(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

#[test]
fn an_interrupted_move_will_not_overwrite_a_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("guard.db");
    let wal = suffixed(&source, "-wal");
    let saved_wal = root.join("guard.db.corrupt-fixture-wal");
    fs::write(&source, b"database").unwrap();
    fs::write(&wal, b"original sidecar").unwrap();
    MovePlan::from_source(&source, "fixture")
        .unwrap()
        .publish(root)
        .unwrap();
    rename_no_replace(&wal, &saved_wal).unwrap();
    fs::write(&wal, b"replacement sidecar").unwrap();

    assert!(reconcile(root, deadline()).is_err());
    assert_eq!(fs::read(wal).unwrap(), b"replacement sidecar");
    assert_eq!(fs::read(saved_wal).unwrap(), b"original sidecar");
    assert!(root.join(PENDING_FILE).is_file());
}

#[cfg(unix)]
#[test]
fn a_link_cannot_supply_a_recovery_journal() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let original = root.join("original");
    fs::write(&original, b"untrusted journal").unwrap();
    std::os::unix::fs::symlink(&original, root.join(PENDING_FILE)).unwrap();
    let error = reconcile(root, deadline()).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
    assert_eq!(fs::read(original).unwrap(), b"untrusted journal");
}

#[test]
fn failed_store_move_restores_already_moved_sidecars() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let source = root.join("guard.db");
    let target = root.join("guard.db.corrupt-fixture");
    let wal = suffixed(&source, "-wal");
    let saved_wal = suffixed(&target, "-wal");
    fs::write(&source, b"database").unwrap();
    fs::write(&wal, b"sidecar").unwrap();
    let moves = planned_moves(&source, &target).unwrap();
    fs::write(&target, b"existing quarantine").unwrap();

    assert!(move_store(&moves).is_err());
    assert_eq!(fs::read(&wal).unwrap(), b"sidecar");
    assert!(!saved_wal.exists());
    assert_eq!(fs::read(&source).unwrap(), b"database");
    assert_eq!(fs::read(&target).unwrap(), b"existing quarantine");
}
