//! Recover a store that the native evidence writer reported as unusable.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::{observe_store_health, quarantine, recovery_schema, ObservedStoreHealth};
use crate::hook_evidence_store_gate::{hold_recovery_storage_gate, QUARANTINE_PENDING_FILE};
use crate::store_quarantine_forensics::Facts;

static RECOVERING_HOMES: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Mutex::default);

struct RecoveryLease(PathBuf);

impl RecoveryLease {
    fn acquire(home: &Path) -> Option<Self> {
        RECOVERING_HOMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(home.to_owned())
            .then(|| Self(home.to_owned()))
    }
}

impl Drop for RecoveryLease {
    fn drop(&mut self) {
        RECOVERING_HOMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// Disk operations can stall inside the OS. Keep one worker per home and
/// leave the caller free to submit work even if SQLite never returns.
pub(crate) fn start_evidence_store_recovery<T: Send + 'static>(
    home: &Path,
    recover: impl FnOnce(&Path) -> T + Send + 'static,
) -> Option<mpsc::Receiver<T>> {
    let lease = RecoveryLease::acquire(home)?;
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new()
        .name("guard-evidence-recovery".to_owned())
        .spawn(move || {
            let result = recover(&lease.0);
            drop(lease);
            let _ = sender.send(result);
        })
        .ok()?;
    Some(receiver)
}

pub(crate) fn recover_evidence_store(
    home: &Path,
    code: &str,
    key: &str,
    timeout: Duration,
) -> bool {
    recover_evidence_store_identity(home, code, key, timeout).is_some()
}

/// Identifies the healthy database verified by the recovery worker. SQLite
/// may change size and mtime before the resident consumes the result.
pub(crate) struct RecoveredStore(String);

impl RecoveredStore {
    pub(crate) fn from_key(key: &str) -> Option<Self> {
        Self::file_id(key).map(|id| Self(id.to_owned()))
    }

    fn file_id(key: &str) -> Option<&str> {
        key.rsplitn(3, ':').nth(2)
    }

    pub(crate) fn matches(&self, path: &Path) -> bool {
        quarantine::file_key(path)
            .ok()
            .flatten()
            .as_deref()
            .and_then(Self::file_id)
            == Some(self.0.as_str())
    }
}

/// Called under the storage gate after the active store passes a health check.
pub(crate) fn proves_store_health(path: &Path, original: &str) -> bool {
    RecoveredStore::from_key(original).is_some_and(|proof| proof.matches(path))
        || matches_recovered_replacement(path, original)
}

/// Rebind a confirmed corrupt store under the caller's exclusive storage gate.
/// Only the original file or a verified replacement can acquire a fresh key.
pub(crate) fn refreshed_corrupt_store_key(
    path: &Path,
    previous: &str,
    repaired: Option<&RecoveredStore>,
) -> Option<String> {
    let current = quarantine::file_key(path).ok()??;
    (current != previous
        && (repaired.is_some_and(|proof| proof.matches(path))
            || proves_store_health(path, previous)))
    .then_some(current)
}

/// Check the receipt's identity binding under the storage gate.
fn matches_recovered_replacement(path: &Path, original: &str) -> bool {
    super::recovery_receipt::matches(path, original)
}

pub(crate) fn recover_evidence_store_identity(
    home: &Path,
    code: &str,
    key: &str,
    timeout: Duration,
) -> Option<RecoveredStore> {
    let deadline = Instant::now().checked_add(timeout)?;
    let outcome = attempt(home, code, Some(key), true, deadline, Staging::Resident)?;
    RecoveredStore::from_key(outcome.verified_key.as_deref()?)
}

/// Settle a terminal evidence notice. Legacy notices without a captured
/// identity bind to the active database under the recovery gate.
pub(super) fn recover_evidence_notice(
    home: &Path,
    code: &str,
    key: Option<&str>,
    accept_healthy: bool,
    deadline: Instant,
    staged: Option<&Path>,
) -> Option<serde_json::Value> {
    attempt(
        home,
        code,
        key,
        accept_healthy,
        deadline,
        Staging::Standalone(staged),
    )
    .map(|outcome| outcome.reply)
}

enum Staging<'a> {
    Resident,
    Standalone(Option<&'a Path>),
}

fn attempt(
    home: &Path,
    code: &str,
    expected_key: Option<&str>,
    accept_healthy: bool,
    deadline: Instant,
    staging: Staging<'_>,
) -> Option<quarantine::RecoveryOutcome> {
    if !matches!(
        code,
        "native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"
    ) || !home.is_absolute()
        || Instant::now() >= deadline
    {
        return None;
    }
    // A previous attempt can have published the new database before clearing
    // its marker. Finish the plan even when no space remains to stage again.
    let pending = home.join(QUARANTINE_PENDING_FILE);
    if pending.symlink_metadata().is_ok() {
        let result = quarantine::resume(home, deadline).ok()?;
        if result.reply["status"] != "ready" {
            return recovered(home, expected_key, accept_healthy, result);
        }
    }
    let path = home.join("guard.db");
    let key = {
        let _gate = hold_recovery_storage_gate(home, deadline).ok()?;
        if !matches!(pending.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return None;
        }
        let key = quarantine::file_key(&path).ok()??;
        let exact = expected_key.is_none_or(|expected| expected == key);
        let proven =
            exact || expected_key.is_some_and(|expected| proves_store_health(&path, expected));
        if !proven {
            return None;
        }
        let health = observe_store_health(&path, deadline);
        if quarantine::file_key(&path).ok()?.as_deref() != Some(key.as_str()) {
            return None;
        }
        if health == ObservedStoreHealth::Healthy {
            return accept_healthy.then(|| quarantine::RecoveryOutcome {
                reply: serde_json::json!({"status": "healthy"}),
                verified_key: Some(key),
            });
        }
        // A terminal notice can race the live watcher's refresh. Rebind
        // only after observing stable corruption in the proven file.
        (exact || health == ObservedStoreHealth::Corrupt).then_some(key)?
    };
    if Instant::now() >= deadline {
        return None;
    }

    let scratch;
    let staged = match staging {
        // A standalone client may need to kill the command. Only its caller
        // can clean up scratch files reliably, and a journal needs no new stage.
        Staging::Standalone(Some(staged)) => staged.to_owned(),
        Staging::Standalone(None) => {
            return Some(quarantine::RecoveryOutcome {
                reply: serde_json::json!({"status": "staging_required", "store_key": key}),
                verified_key: None,
            });
        }
        Staging::Resident => {
            let mut builder = tempfile::Builder::new();
            builder.prefix("sqlite-recovery-").rand_bytes(12);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                builder.permissions(std::fs::Permissions::from_mode(0o700));
            }
            scratch = builder.tempdir_in(home).ok()?;
            scratch.path().join("guard.db")
        }
    };
    recovery_schema::stage(home, &staged).ok()?;
    let now = chrono::Utc::now();
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).ok()?;
    let nonce = hex::encode(nonce);
    let quarantine_id = format!("{}-{nonce}", now.format("%Y%m%dT%H%M%S%6fZ"));
    let remaining = deadline.checked_duration_since(Instant::now())?;
    let result = quarantine::quarantine(
        home,
        &quarantine_id,
        &staged,
        Some(Facts::evidence_writer_failure(code, now)),
        Some(quarantine::ExpectedStore::Key(&key)),
        remaining,
    )
    .ok()?;
    recovered(home, Some(&key), accept_healthy, result)
}

fn recovered(
    home: &Path,
    key: Option<&str>,
    accept_healthy: bool,
    result: quarantine::RecoveryOutcome,
) -> Option<quarantine::RecoveryOutcome> {
    result.verified_key.as_ref()?;
    let path = match result.reply["status"].as_str() {
        Some("healthy") if accept_healthy => home.join("guard.db"),
        Some("reinitialized" | "reinitialized_salvaged") => {
            let id = result.reply["quarantine_id"].as_str()?;
            home.join(format!("guard.db.corrupt-{id}"))
        }
        _ => return None,
    };
    key.is_none_or(|key| {
        RecoveredStore::from_key(key).is_some_and(|original| original.matches(&path))
    })
    .then_some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_legacy_command_verifies_the_notice_and_recovers_keyless_corruption() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let path = home.join("guard.db");
        super::super::Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE example (id INTEGER)")
            .unwrap();
        drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, Duration::ZERO).unwrap());
        let staging = tempfile::Builder::new()
            .prefix("sqlite-recovery-")
            .tempdir_in(&home)
            .unwrap();
        let staged_path = staging.path().join("guard.db");
        let request = |store_key: Option<&str>, accept_healthy: bool, staged: Option<&Path>| {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "schema": "sqlite-store-probe.v1",
                "op": "recover_evidence",
                "path": path,
                "guard_home": home,
                "staged": staged,
                "wait_seconds": 5.0,
                "evidence_recovery": {
                    "code": "native_guard_store_sqlite_io",
                    "store_key": store_key,
                    "accept_healthy": accept_healthy,
                },
            }))
            .unwrap();
            let response = super::super::run_command(bytes.as_slice()).unwrap();
            serde_json::from_slice::<serde_json::Value>(&response).unwrap()
        };
        assert_eq!(request(None, false, None)["status"], "unverified");
        assert_eq!(request(None, true, None)["status"], "healthy");

        let corrupt = b"not a SQLite database";
        std::fs::write(&path, corrupt).unwrap();
        assert_eq!(
            request(Some("different-store"), true, Some(&staged_path))["status"],
            "unverified"
        );
        let without_stage = request(None, false, None);
        assert_eq!(without_stage["status"], "staging_required");
        let current_key = quarantine::file_key(&path).unwrap().unwrap();
        assert_eq!(without_stage["store_key"], current_key);
        assert_eq!(std::fs::read(&path).unwrap(), corrupt);
        let outcome = request(Some(&current_key), false, Some(&staged_path));
        assert_eq!(outcome["status"], "reinitialized");
        let id = outcome["quarantine_id"].as_str().unwrap();
        assert_eq!(
            std::fs::read(home.join(format!("guard.db.corrupt-{id}"))).unwrap(),
            corrupt
        );
    }

    #[test]
    fn standalone_scratch_is_resolved_by_the_runtime() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let path = home.join("guard.db");
        drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, Duration::ZERO).unwrap());
        std::fs::write(&path, b"not a SQLite database").unwrap();
        let scratch = tempfile::Builder::new()
            .prefix("sqlite-recovery-")
            .tempdir_in(&home)
            .unwrap();
        let request = |directory: &Path| {
            let bytes = serde_json::to_vec(&serde_json::json!({
                "schema": "sqlite-store-probe.v1",
                "op": "recover_evidence_with_scratch",
                "path": path,
                "guard_home": home,
                "staged": directory,
                "wait_seconds": 5.0,
                "evidence_recovery": {
                    "code": "native_guard_store_sqlite_corrupt",
                    "store_key": quarantine::file_key(&path).unwrap().unwrap(),
                    "accept_healthy": false,
                },
            }))
            .unwrap();
            super::super::run_command(bytes.as_slice())
        };
        assert!(request(&home).is_err());
        let reply: serde_json::Value =
            serde_json::from_slice(&request(scratch.path()).unwrap()).unwrap();
        assert_eq!(reply["status"], "reinitialized");
        assert!(!scratch.path().join("guard.db").exists());
    }

    #[test]
    fn a_terminal_notice_recovers_its_changed_file_and_accepts_a_verified_retry() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let path = home.join("guard.db");
        let unrelated = home.join("unrelated.db");
        let timeout = Duration::from_secs(5);
        drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, timeout).unwrap());
        std::fs::write(&path, b"first corrupt state").unwrap();
        std::fs::write(&unrelated, b"another corrupt store").unwrap();
        let original = quarantine::file_key(&path).unwrap().unwrap();
        let foreign = quarantine::file_key(&unrelated).unwrap().unwrap();
        let changed = b"different corruption in the original file";
        std::fs::write(&path, changed).unwrap();
        let staging = tempfile::Builder::new()
            .prefix("sqlite-recovery-")
            .tempdir_in(&home)
            .unwrap();
        let staged = staging.path().join("guard.db");
        let recover = |key: &str, accept_healthy| {
            recover_evidence_notice(
                &home,
                "native_guard_store_sqlite_corrupt",
                Some(key),
                accept_healthy,
                Instant::now() + timeout,
                Some(&staged),
            )
        };
        assert!(recover(&foreign, false).is_none());
        assert_eq!(std::fs::read(&path).unwrap(), changed);
        let result = recover(&original, false).unwrap();
        assert_eq!(result["status"], "reinitialized");
        let id = result["quarantine_id"].as_str().unwrap();
        assert_eq!(
            std::fs::read(home.join(format!("guard.db.corrupt-{id}"))).unwrap(),
            changed
        );
        assert!(recover(&original, false).is_none());
        assert_eq!(recover(&original, true).unwrap()["status"], "healthy");
        assert!(recover(&foreign, true).is_none());
    }

    #[test]
    fn a_healthy_store_only_acknowledges_its_own_failure_notice() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let path = home.join("guard.db");
        let connection = super::super::Connection::open(&path).unwrap();
        connection
            .execute_batch("CREATE TABLE example (id INTEGER)")
            .unwrap();
        drop(connection);
        let timeout = Duration::from_secs(5);
        drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, timeout).unwrap());
        let key = quarantine::file_key(&path).unwrap().unwrap();
        let code = "native_guard_store_sqlite_io";
        assert!(recover_evidence_store(&home, code, &key, timeout));
        assert!(!recover_evidence_store(
            &home,
            code,
            "different-store",
            timeout
        ));
        assert_eq!(
            quarantine::file_key(&path).unwrap().as_deref(),
            Some(key.as_str())
        );
    }

    #[test]
    fn a_recovery_proof_tracks_the_verified_file_across_writes() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap();
        let active = home.join("guard.db");
        drop(crate::hook_evidence_store_gate::hold_storage_gate(&home, Duration::ZERO).unwrap());
        let connection = super::super::Connection::open(&active).unwrap();
        connection
            .execute_batch("CREATE TABLE example (id INTEGER)")
            .unwrap();
        drop(connection);
        let key = quarantine::file_key(&active).unwrap().unwrap();
        let proof = recover_evidence_store_identity(
            &home,
            "native_guard_store_sqlite_io",
            &key,
            Duration::from_secs(5),
        )
        .unwrap();
        let connection = super::super::Connection::open(&active).unwrap();
        connection
            .execute_batch("CREATE TABLE additional (id INTEGER)")
            .unwrap();
        drop(connection);
        assert_ne!(
            quarantine::file_key(&active).unwrap().as_deref(),
            Some(key.as_str())
        );
        assert!(proof.matches(&active));
        assert!(proves_store_health(&active, &key));

        let displaced = home.join("displaced.db");
        std::fs::rename(&active, &displaced).unwrap();
        std::fs::copy(&displaced, &active).unwrap();
        assert!(!proof.matches(&active));
        assert!(!proves_store_health(&active, &key));
    }
}
