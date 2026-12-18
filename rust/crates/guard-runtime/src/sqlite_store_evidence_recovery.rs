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

/// Check the receipt's identity binding under the storage gate.
pub(crate) fn matches_recovered_replacement(path: &Path, original: &str) -> bool {
    super::recovery_receipt::matches(path, original)
}

pub(crate) fn recover_evidence_store_identity(
    home: &Path,
    code: &str,
    key: &str,
    timeout: Duration,
) -> Option<RecoveredStore> {
    if !matches!(
        code,
        "native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"
    ) || !home.is_absolute()
    {
        return None;
    }
    let deadline = Instant::now().checked_add(timeout)?;
    attempt(home, code, key, deadline)
}

fn attempt(home: &Path, code: &str, key: &str, deadline: Instant) -> Option<RecoveredStore> {
    if Instant::now() >= deadline {
        return None;
    }
    // A previous attempt can have published the new database before clearing
    // its marker. Finish the plan even when no space remains to stage again.
    let pending = home.join(QUARANTINE_PENDING_FILE);
    if pending.symlink_metadata().is_ok() {
        let result = quarantine::resume(home, deadline).ok()?;
        if result.reply["status"] != "ready" {
            return recovered(home, key, &result);
        }
    }
    let path = home.join("guard.db");
    {
        let _gate = hold_recovery_storage_gate(home, deadline).ok()?;
        if !matches!(pending.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return None;
        }
        if quarantine::file_key(&path).ok()?.as_deref() != Some(key) {
            return None;
        }
        if observe_store_health(&path, deadline) == ObservedStoreHealth::Healthy {
            return (quarantine::file_key(&path).ok()?.as_deref() == Some(key))
                .then(|| RecoveredStore::from_key(key))
                .flatten();
        }
    }
    if Instant::now() >= deadline {
        return None;
    }

    let mut scratch = tempfile::Builder::new();
    scratch.prefix("sqlite-recovery-").rand_bytes(12);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        scratch.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let scratch = scratch.tempdir_in(home).ok()?;
    let staged = scratch.path().join("guard.db");
    recovery_schema::stage(home, &staged).ok()?;
    let now = chrono::Utc::now();
    let nonce = scratch
        .path()
        .file_name()?
        .to_str()?
        .strip_prefix("sqlite-recovery-")?;
    let quarantine_id = format!("{}-{nonce}", now.format("%Y%m%dT%H%M%S%6fZ"));
    let remaining = deadline.checked_duration_since(Instant::now())?;
    let result = quarantine::quarantine(
        home,
        &quarantine_id,
        &staged,
        Some(Facts::evidence_writer_failure(code, now)),
        Some(quarantine::ExpectedStore::Key(key)),
        remaining,
    )
    .ok()?;
    recovered(home, key, &result)
}

fn recovered(
    home: &Path,
    key: &str,
    result: &quarantine::RecoveryOutcome,
) -> Option<RecoveredStore> {
    let installed_key = result.verified_key.as_deref()?;
    let path = match result.reply["status"].as_str() {
        Some("healthy") => home.join("guard.db"),
        Some("reinitialized" | "reinitialized_salvaged") => {
            let id = result.reply["quarantine_id"].as_str()?;
            home.join(format!("guard.db.corrupt-{id}"))
        }
        _ => return None,
    };
    (quarantine::file_key(&path).ok().flatten().as_deref() == Some(key))
        .then(|| RecoveredStore::from_key(installed_key))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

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
