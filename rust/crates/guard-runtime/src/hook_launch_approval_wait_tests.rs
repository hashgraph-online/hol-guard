//! Actual launch approval wait storage-gate and SQLite boundaries.
use super::{snapshot, wait, PollError};
use crate::guard_store_args::Args;
use crate::hook_evidence_store_gate::{QUARANTINE_PENDING_FILE, STORAGE_GATE_FILE_NAME};
use crate::local_store_read::SUPPORTED_SCHEMA_VERSION;
use fs2::FileExt;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("guard.db");
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE approval_requests (request_id TEXT PRIMARY KEY, status TEXT); \
             INSERT INTO approval_requests VALUES ('a','resolved'), ('b','pending');",
        )
        .unwrap();
    (home, path)
}

fn poll(path: &Path, request_ids: &[&str]) -> Result<Value, PollError> {
    let args = json!({"request_ids": request_ids});
    snapshot(
        path,
        &Args(args.as_object().unwrap()),
        Duration::from_millis(20),
    )
}

fn wait_request(path: &Path, ids: &[&str], seconds: u64) -> Result<Value, String> {
    wait(
        &serde_json::to_vec(&json!({
            "store_path": path,
            "guard_home": path.parent().unwrap(),
            "request_ids": ids,
            "timeout_seconds": seconds,
        }))
        .unwrap(),
    )
}

#[test]
fn actual_gate_collision_retries_but_released_gate_reads_existing_queue() {
    let (home, path) = fixture();
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(home.path().join(STORAGE_GATE_FILE_NAME))
        .unwrap();
    FileExt::try_lock_exclusive(&lock).unwrap();
    assert_eq!(poll(&path, &["a"]), Err(PollError::Busy));
    FileExt::unlock(&lock).unwrap();
    assert_eq!(
        poll(&path, &["a", "b", "missing"]).unwrap(),
        json!({"resolved":false,"pending_request_ids":["b","missing"],"resolved_request_ids":["a"]})
    );
    assert_eq!(wait_request(&path, &["a"], 0).unwrap()["resolved"], true);
}

#[test]
fn actual_quarantine_is_terminal_even_with_resolved_queue() {
    let (home, path) = fixture();
    let marker = home.path().join(QUARANTINE_PENDING_FILE);
    fs::write(&marker, b"pending").unwrap();
    assert_eq!(poll(&path, &["a"]), Err(PollError::Unavailable));
    assert_eq!(
        wait_request(&path, &["a"], 0),
        Err("launch_approval_store_unavailable".into())
    );
    assert_eq!(fs::read(&marker).unwrap().as_slice(), b"pending");
    // The poll never completes or clears quarantine on its own.
    fs::remove_file(&marker).unwrap();
    assert_eq!(poll(&path, &["a"]).unwrap()["resolved"], true);
}

#[cfg(unix)]
#[test]
fn dangling_quarantine_marker_is_still_unavailable() {
    let (home, path) = fixture();
    let marker = home.path().join(QUARANTINE_PENDING_FILE);
    std::os::unix::fs::symlink(home.path().join("missing"), &marker).unwrap();
    assert_eq!(poll(&path, &["a"]), Err(PollError::Unavailable));
    assert!(fs::symlink_metadata(marker)
        .unwrap()
        .file_type()
        .is_symlink());
}

#[test]
fn unusable_gate_path_is_not_transient_contention() {
    let (home, path) = fixture();
    fs::create_dir(home.path().join(STORAGE_GATE_FILE_NAME)).unwrap();
    assert_eq!(poll(&path, &["a"]), Err(PollError::Unavailable));
}

#[test]
fn sqlite_exclusive_lock_is_retryable_and_gate_is_released() {
    let (_home, path) = fixture();
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch("PRAGMA journal_mode=DELETE; BEGIN EXCLUSIVE;")
        .unwrap();
    assert_eq!(poll(&path, &["a"]), Err(PollError::Busy));
    writer.execute_batch("ROLLBACK;").unwrap();
    assert_eq!(poll(&path, &["a"]).unwrap()["resolved"], true);
}

#[test]
fn malformed_or_newer_schema_is_terminal_not_contention() {
    let (_home, path) = fixture();
    let writer = Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "CREATE TABLE local_cli_schema_migration \
             (singleton INTEGER PRIMARY KEY, version INTEGER, checksum TEXT); \
             INSERT INTO local_cli_schema_migration VALUES (1, 1, 'invalid');",
        )
        .unwrap();
    assert_eq!(poll(&path, &["a"]), Err(PollError::Unavailable));
    writer
        .execute(
            "UPDATE local_cli_schema_migration SET version=?",
            [SUPPORTED_SCHEMA_VERSION + 1],
        )
        .unwrap();
    assert_eq!(poll(&path, &["a"]), Err(PollError::Unavailable));
}

#[test]
fn zero_deadline_returns_existing_pending_partition_and_never_launches() {
    let (_home, path) = fixture();
    assert_eq!(
        wait_request(&path, &["a", "b"], 0).unwrap(),
        json!({"resolved":false,"pending_request_ids":["b"],"resolved_request_ids":["a"]})
    );
}
