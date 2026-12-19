//! Record a home's finished contained runs and recover its live evidence store.
//!
//! The sink saves a finished run and never reaches the resident again; its
//! copy waits a few seconds for the box's denials before it is due. The
//! regular drain runs only when another submission reaches this home's
//! writer, so a run whose harness sends nothing more to the resident (calls
//! the daemon answers, or the last call of a session) stayed saved and its
//! `contained_run_finished` event, with the denial counts, was never written.
//!
//! One thread per home, started by the first drain, reads the saved runs once
//! per interval and takes the writer slot only when a run is due, so the
//! writer's other callers are not held up. It stops once the home has no live
//! writer, and the next drain starts it again.
//! SQLite recovery runs in a separate bounded worker, even when the writer
//! has no new submissions.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, TryLockError};
use std::time::{Duration, Instant};

use super::super::contained_failure::spool;
use super::{canonical_home, slot, ResidentWriter};
use crate::hook_evidence_store_gate::try_exclusive_storage_gate;
use crate::sqlite_store_probe::{
    observe_store_health, recover_evidence_store_identity, refreshed_corrupt_store_key,
    start_evidence_store_recovery, ObservedStoreHealth,
};

/// How often a home's saved runs are read.
const WATCH_INTERVAL: Duration = Duration::from_secs(1);
const RECOVERY_BUDGET: Duration = Duration::from_secs(5);

fn watched() -> &'static Mutex<HashSet<PathBuf>> {
    static WATCHED: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    WATCHED.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Start `home`'s run watcher unless one is running.
pub(super) fn ensure_watching(home: &Path) -> bool {
    let home = canonical_home(home);
    if !watched()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(home.clone())
    {
        return true;
    }
    let thread_home = home.clone();
    let spawned = std::thread::Builder::new()
        .name("guard-contained-run-watch".to_owned())
        .spawn(move || {
            while look(&thread_home, spool::runs_due, spool::drain_runs_now) {
                std::thread::sleep(WATCH_INTERVAL);
            }
        });
    if spawned.is_err() {
        forget(&home);
        return false;
    }
    true
}

fn forget(home: &Path) {
    watched()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&canonical_home(home));
}

/// One look at `home`: drain its runs when `due` says one is ready. `false`
/// once the home has no live writer. A slot busy with another request counts
/// as live, and the run waits for the next look.
///
/// The watch is forgotten while the slot is still held. A writer started
/// after that takes the slot first and finds no watch, so it starts its own.
fn look(
    home: &Path,
    due: impl Fn(&Path) -> bool,
    drain: impl Fn(&Path, &guard_command::hook_evidence_writer::RuntimeHookEvidenceWriter),
) -> bool {
    let ready = due(home);
    let slot = slot(&canonical_home(home));
    let held = match slot.writer.try_lock() {
        Ok(held) => held,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return true,
    };
    let Some(resident) = held.as_ref().filter(|resident| live(resident)) else {
        forget(home);
        return false;
    };
    if ready {
        drain(home, resident.writer.as_ref());
    }
    schedule_recovery(home, resident);
    true
}

fn schedule_recovery(home: &Path, resident: &ResidentWriter) {
    let Some(notice) = resident.fatal.pending() else {
        return;
    };
    let Some(key) = notice.store_key else {
        return;
    };
    let signal = resident.fatal.clone();
    let _ = start_evidence_store_recovery(home, move |home| {
        let proof = recover_evidence_store_identity(home, notice.code, &key, RECOVERY_BUDGET);
        let Ok(_gate) = try_exclusive_storage_gate(home) else {
            return;
        };
        let db = home.join("guard.db");
        match observe_store_health(&db, Instant::now() + WATCH_INTERVAL) {
            ObservedStoreHealth::Healthy => {
                if let Some(proof) = proof.filter(|proof| proof.matches(&db)) {
                    signal.record_recovery(notice.id, proof);
                }
            }
            ObservedStoreHealth::Corrupt => {
                if let Some(current) = refreshed_corrupt_store_key(&db, &key, proof.as_ref()) {
                    signal.refresh_corrupt_store_key(&notice.id, current);
                }
            }
            _ => {}
        }
    });
}

fn live(resident: &ResidentWriter) -> bool {
    !resident.writer.is_stopping() && !resident.writer.has_exited()
}

#[cfg(test)]
#[path = "hook_evidence_run_watch_tests.rs"]
mod tests;
