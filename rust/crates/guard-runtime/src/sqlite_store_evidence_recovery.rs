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
    if !matches!(
        code,
        "native_guard_store_sqlite_corrupt" | "native_guard_store_sqlite_io"
    ) || !home.is_absolute()
    {
        return false;
    }
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return false;
    };
    attempt(home, code, key, deadline).unwrap_or(false)
}

fn attempt(home: &Path, code: &str, key: &str, deadline: Instant) -> Option<bool> {
    if Instant::now() >= deadline {
        return Some(false);
    }
    // A previous attempt can have published the new database before clearing
    // its marker. Finish the plan even when no space remains to stage again.
    let pending = home.join(QUARANTINE_PENDING_FILE);
    if pending.symlink_metadata().is_ok() {
        let result = quarantine::resume(home, deadline).ok()?;
        if result["status"] != "ready" {
            return Some(recovered(home, key, &result));
        }
    }
    let path = home.join("guard.db");
    {
        let _gate = hold_recovery_storage_gate(home, deadline).ok()?;
        if !matches!(pending.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return Some(false);
        }
        if quarantine::file_key(&path).ok()?.as_deref() != Some(key) {
            return Some(false);
        }
        if observe_store_health(&path, deadline) == ObservedStoreHealth::Healthy {
            return Some(quarantine::file_key(&path).ok()?.as_deref() == Some(key));
        }
    }
    if Instant::now() >= deadline {
        return Some(false);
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
    Some(recovered(home, key, &result))
}

fn recovered(home: &Path, key: &str, result: &serde_json::Value) -> bool {
    let path = match result["status"].as_str() {
        Some("healthy") => home.join("guard.db"),
        Some("reinitialized" | "reinitialized_salvaged") => {
            let Some(id) = result["quarantine_id"].as_str() else {
                return false;
            };
            home.join(format!("guard.db.corrupt-{id}"))
        }
        _ => return false,
    };
    quarantine::file_key(&path).ok().flatten().as_deref() == Some(key)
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
}
