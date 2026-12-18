use super::*;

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

    assert!(matches!(reconcile(root).unwrap(), Reconciled::Ready));
    assert_eq!(fs::read(wal).unwrap(), b"sidecar");
    assert!(!saved_wal.exists());
    assert!(!root.join(PENDING_FILE).exists());
    drop(gate);
    assert!(hold_storage_gate(root, Duration::ZERO).is_ok());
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
    fs::write(&staged, b"replacement").unwrap();
    let mut plan = MovePlan::from_source(&source, "fixture").unwrap();
    plan.replacement = file_key(&staged).unwrap();
    plan.salvage = (true, false);
    plan.publish(root).unwrap();
    move_store(&planned_moves(&source, &target).unwrap()).unwrap();

    let Reconciled::Quarantined(plan) = reconcile(root).unwrap() else {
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
    let reply = resume(root).unwrap();
    assert_eq!(reply["status"], "reinitialized_salvaged");
    assert_eq!(reply["salvage"]["cloud_review"], true);
    assert_eq!(fs::read(&source).unwrap(), b"replacement");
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
    fs::write(&prepared, b"prepared").unwrap();
    let mut plan = MovePlan::from_source(&source, "fixture").unwrap();
    plan.replacement = file_key(&prepared).unwrap();
    plan.publish(root).unwrap();
    move_store(&planned_moves(&source, &target).unwrap()).unwrap();
    fs::write(&source, b"unknown").unwrap();

    assert!(reconcile(root).is_err());
    assert!(root.join(PENDING_FILE).exists());
    fs::remove_file(&source).unwrap();
    rename_no_replace(&prepared, &source).unwrap();
    fs::create_dir(root.join("guard.db.corrupt-fixture.forensics.json")).unwrap();
    let Reconciled::Installed(plan) = reconcile(root).unwrap() else {
        panic!("the recorded replacement should still install");
    };
    let reply = installed(&plan);
    assert_eq!(reply["quarantine_id"], "fixture");
    assert_eq!(reply["forensics_write_failed"], true);
    assert!(!root.join(PENDING_FILE).exists());
    assert_eq!(fs::read(source).unwrap(), b"prepared");
    assert_eq!(fs::read(target).unwrap(), b"original");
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

    assert!(reconcile(root).is_err());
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
    let error = reconcile(root).unwrap_err();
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
