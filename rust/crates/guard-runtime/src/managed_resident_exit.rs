//! Close out one supervised resident run.
//!
//! The client that asked for a resident is a one-shot process and is usually
//! gone before the resident it spawned has finished. The supervisor is the
//! only process that outlives that client and reaps the serving child, so it
//! is the one place that can say whether a run was an orderly
//! start-serve-exit cycle or a failure, and the only place that can keep the
//! child's stderr.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use super::resident_failure_log;
use super::restart_budget;

/// The supervisor keeps writing in the runtime scope after its serving child
/// is gone: the stderr record first, then the restart budget. A stop that
/// only proves the child has exited can return while those writes are still
/// open, and on Windows the handles they hold make the scope directory
/// impossible to remove. The supervisor therefore holds this file shared for
/// its whole run, from before the spawn until after the record is written,
/// and a stop takes the exclusive lock so that "stopped" means no supervisor
/// is still inside the scope.
///
/// A Unix scope can be removed while a supervisor still has files open in
/// it, but not while the supervisor is still creating them, so a Unix stop
/// waits for the hold as well. It waits only within its own deadline, since
/// making every Unix stop wait out the supervisor's stderr tail would push it
/// past the bound callers give it.
const SUPERVISOR_HOLD_FILE: &str = "supervisor-exit.v1.lock";
/// A supervisor that has already reaped its child has one bounded record
/// write and the budget lock left to do, so a stop polls for the hold rather
/// than sleeping out its whole bound.
const SUPERVISOR_QUIESCE_RETRY_DELAY: Duration = Duration::from_millis(10);
/// A stop holds the lock exclusively only for the instant of its probe, so a
/// supervisor that meets one retries for this long rather than running its
/// whole child without a hold.
const SUPERVISOR_HOLD_CLAIM_TIMEOUT: Duration = Duration::from_millis(250);
/// How long a stop waits for the supervisors inside the scope to finish.
///
/// This must outlast everything a supervisor still does while holding the
/// scope, not just the writes themselves: it waits up to
/// `MANAGED_STOP_TIMEOUT` for the child's stderr, because a grandchild can
/// keep that pipe open after the resident is gone, and the failure record
/// and the restart budget then take their own bounded lock waits. Bounding the stop by
/// `MANAGED_STOP_TIMEOUT` alone would race that ordinary tail and report a
/// resident that has in fact stopped as still running.
#[cfg(windows)]
const SUPERVISOR_QUIESCE_TIMEOUT: Duration = Duration::from_secs(5);

struct SupervisorHold {
    file: File,
}

impl Drop for SupervisorHold {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

/// The runtime scope of one supervised run, together with the hold that says
/// the supervisor is still inside it. Passing it into
/// [`record_supervised_exit`] by value is what keeps the hold alive for
/// exactly as long as the supervisor writes.
pub(super) struct SupervisedScope {
    scope: PathBuf,
    /// When the scope was claimed, before the child was spawned. A failure
    /// record written after this belongs to a later run.
    started: SystemTime,
    /// The runtime digest and generation of a Unix serving child, which name
    /// its socket, so the socket a killed child left can be removed.
    #[cfg_attr(windows, allow(dead_code))]
    endpoint: Option<(String, u64)>,
    _hold: Option<SupervisorHold>,
}

/// Resolve the scope of a run that is about to be spawned and claim it for
/// this supervisor.
pub(super) fn supervised_scope(state_base: &Path, digest: &str) -> Result<SupervisedScope, String> {
    let scope = crate::resident_state::state_scope(state_base, digest)?;
    let started = SystemTime::now();
    let hold = hold_scope(&scope);
    Ok(SupervisedScope {
        scope,
        started,
        endpoint: None,
        _hold: hold,
    })
}

/// [`supervised_scope`] for a Unix serving child: once the child has exited,
/// [`record_supervised_run`] also removes the socket it bound and its emptied
/// socket directory, which a child that was killed cannot do itself.
#[cfg_attr(windows, allow(dead_code))]
pub(super) fn supervised_run(
    state_base: &Path,
    digest: &str,
    generation: u64,
) -> Result<SupervisedScope, String> {
    let mut supervised = supervised_scope(state_base, digest)?;
    supervised.endpoint = Some((digest.to_owned(), generation));
    Ok(supervised)
}

/// Claiming the scope is best effort: a hold that cannot be taken leaves the
/// stop path exactly as it was before, and a resident must still start.
fn hold_scope(scope: &Path) -> Option<SupervisorHold> {
    let file = open_hold_file(scope).ok()?;
    let deadline = Instant::now() + SUPERVISOR_HOLD_CLAIM_TIMEOUT;
    while fs2::FileExt::try_lock_shared(&file).is_err() {
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(SUPERVISOR_QUIESCE_RETRY_DELAY);
    }
    Some(SupervisorHold { file })
}

#[cfg(not(windows))]
fn open_hold_file(scope: &Path) -> Result<File, String> {
    let private_root = crate::resident_state::private_root_for_scope(scope)?;
    crate::resident_state::private_lock_file(&scope.join(SUPERVISOR_HOLD_FILE), &private_root)
}

#[cfg(windows)]
fn open_hold_file(scope: &Path) -> Result<File, String> {
    let private_root = crate::resident_state::private_root_for_scope(scope)?;
    let path = scope.join(SUPERVISOR_HOLD_FILE);
    let (file, directory_binding) = crate::resident_state::private_lock_file(&path, &private_root)?;
    // The supervisor must not hold a directory barrier for its child's
    // lifetime; other clients still bind this ancestry.
    drop(directory_binding);
    Ok(file)
}

/// Quiesce the scope while holding the home-wide startup lock a client takes
/// before it spawns, so no new supervisor can claim the scope while the probe
/// waits and keep it claimed for its resident's whole life.
///
/// The lock is handed back so the caller can clear the restart budget under
/// it. Without it a start may already have charged the budget for a new run,
/// and that charge must stand.
#[cfg(windows)]
pub(super) fn quiesce_under_startup_lock(
    state_base: &Path,
    digest: &str,
    scope: &Path,
    _deadline: Instant,
) -> Result<Option<crate::resident_state::StartupLock>, String> {
    let startup = hold_startup_for_quiesce(state_base, digest);
    wait_for_supervisor_quiesce(scope)?;
    Ok(startup)
}

/// A Unix stop waits for the supervisor's last writes only within its own
/// deadline. The startup lock is still taken for the budget, but only if it
/// is free now, so a start in progress cannot hold up the stop.
#[cfg(not(windows))]
pub(super) fn quiesce_under_startup_lock(
    state_base: &Path,
    digest: &str,
    scope: &Path,
    deadline: Instant,
) -> Result<Option<crate::resident_state::StartupLock>, String> {
    settle_supervisor_writes(scope, deadline);
    if let Ok(Some(lock)) = crate::resident_state::acquire_startup_lock(state_base) {
        return Ok(Some(lock));
    }
    if matches!(
        crate::resident_state::clear_stale_startup_lock(state_base, digest),
        Ok(true)
    ) {
        return Ok(crate::resident_state::acquire_startup_lock(state_base)
            .ok()
            .flatten());
    }
    Ok(None)
}

/// Take the startup lock clients spawn under, waiting out a start that is
/// already under way. Best effort: a lock that cannot be had leaves the probe
/// as it was, bounded by its own timeout.
#[cfg(windows)]
fn hold_startup_for_quiesce(
    state_base: &Path,
    digest: &str,
) -> Option<crate::resident_state::StartupLock> {
    let deadline = Instant::now() + super::MANAGED_STOP_TIMEOUT;
    loop {
        if let Ok(Some(lock)) = crate::resident_state::acquire_startup_lock(state_base) {
            return Some(lock);
        }
        if matches!(
            crate::resident_state::clear_stale_startup_lock(state_base, digest),
            Ok(true)
        ) {
            continue;
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(super::CLIENT_RETRY_DELAY);
    }
}

/// Wait until no supervisor is writing in this scope any more. The caller has
/// already proved the serving children are gone; this proves the processes
/// that reap them have finished their records, so the scope can be read as
/// final and removed.
#[cfg(windows)]
pub(super) fn wait_for_supervisor_quiesce(scope: &Path) -> Result<(), String> {
    wait_for_supervisor_quiesce_within(scope, SUPERVISOR_QUIESCE_TIMEOUT)
}

fn wait_for_supervisor_quiesce_within(scope: &Path, timeout: Duration) -> Result<(), String> {
    let Ok(file) = open_hold_file(scope) else {
        // A hold that cannot be opened cannot have been taken either.
        return Ok(());
    };
    let deadline = Instant::now() + timeout;
    loop {
        if fs2::FileExt::try_lock_exclusive(&file).is_ok() {
            let _ = fs2::FileExt::unlock(&file);
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("native_resident_supervisor_exit_pending".to_owned());
        }
        std::thread::sleep(SUPERVISOR_QUIESCE_RETRY_DELAY);
    }
}

/// Wait out any supervisor still inside the scope when a stop finds no
/// resident to shut down. A resident whose one-shot client is gone exits on
/// its own, and its supervisor then keeps writing the run record and the
/// restart budget. A stop that reported "nothing to stop" while those writes
/// were open would hand back a scope that Windows still cannot remove, and
/// one that a Unix caller's recursive removal can find refilled.
///
/// The wait ends at the stop's own deadline and never changes its answer: a
/// supervisor still holding the scope then may belong to a resident that is
/// starting or wedged rather than one that is finishing, and callers bound
/// the whole stop by that deadline.
pub(super) fn wait_for_scope_quiesce(scope: &Path, deadline: Instant) {
    settle_supervisor_writes(scope, deadline);
}

/// Wait for the supervisors in a scope to finish writing, up to the stop's
/// own deadline. On Unix an open file does not stop the scope from being
/// removed, so a supervisor still waiting on a stderr pipe that a grandchild
/// holds is left to finish on its own rather than reported as a failed stop.
fn settle_supervisor_writes(scope: &Path, deadline: Instant) {
    let timeout = deadline.saturating_duration_since(Instant::now());
    let _ = wait_for_supervisor_quiesce_within(scope, timeout);
}

/// Read the serving child's stderr on a thread of its own, handing the bytes
/// back over a channel rather than a join: a grandchild that inherited the
/// pipe can hold it open after the resident itself is gone, and the
/// supervisor must still finish. The pump never touches the record file, so
/// one left behind by an earlier run cannot overwrite a later run's record.
#[cfg(not(windows))]
pub(super) fn capture_resident_stderr(
    child: &mut std::process::Child,
) -> Option<std::sync::mpsc::Receiver<Vec<u8>>> {
    let stderr = child.stderr.take()?;
    let (sender, receiver) = std::sync::mpsc::channel();
    let _pump = std::thread::spawn(move || {
        let _ = sender.send(resident_failure_log::collect_resident_stderr(stderr));
    });
    Some(receiver)
}

/// Hand the restart budget the classification of this exit, and leave the
/// user a record of the runs that were not healthy. A broken record or a
/// busy budget must not change the supervised result, so both are best
/// effort here.
pub(super) fn record_supervised_exit(
    supervised: SupervisedScope,
    stderr: Option<Vec<u8>>,
    success: bool,
    exit_code: Option<i32>,
    ran_for: Duration,
    child_process_id: u32,
) {
    let code = exit_code.map_or_else(|| "none".to_owned(), |code| code.to_string());
    let ran_for_ms = ran_for.as_millis();
    let stop_requested = super::requested_stop::take(&supervised.scope, child_process_id);
    let orderly = restart_budget::orderly_exit(success, ran_for, stop_requested);
    let note = if !success {
        Some(format!(
            "native_resident_managed_exit_failed exit_code={code} ran_for_ms={ran_for_ms}"
        ))
    } else if orderly {
        None
    } else {
        // A resident that reports success before it can have served anything
        // keeps its restart charge; say so where it can be seen.
        Some(format!(
            "native_resident_managed_exit_premature exit_code={code} ran_for_ms={ran_for_ms}"
        ))
    };
    // Stderr the pump has not handed over yet is lost rather than waited for,
    // but the exit note is still written: a pipe held open by a descendant
    // must not cost the user the reason the run ended.
    let stderr = stderr.unwrap_or_default();
    let scope = supervised.scope.clone();
    resident_failure_log::write_run_unless_superseded(
        &scope,
        &stderr,
        note.as_deref(),
        supervised.started,
    );
    let _ = restart_budget::release_after_exit(&scope, orderly, ran_for);
    super::lifecycle_journal::record(
        &scope,
        if !success {
            super::lifecycle_journal::Event::ExitedFailed
        } else if orderly {
            super::lifecycle_journal::Event::ExitedOrderly
        } else {
            super::lifecycle_journal::Event::ExitedPremature
        },
    );
    // The hold is released last: it is what tells a waiting stop that these
    // writes are over.
    drop(supervised);
}

/// Close out a run the Unix supervisor owns, collecting the stderr its pump
/// has read. The pipe can outlive the resident, so the record waits only as
/// long as a stop would.
#[cfg(not(windows))]
pub(super) fn record_supervised_run(
    supervised: SupervisedScope,
    stderr: Option<std::sync::mpsc::Receiver<Vec<u8>>>,
    status: std::process::ExitStatus,
    ran_for: Duration,
    child_process_id: u32,
) {
    let stderr = stderr.and_then(|stderr| stderr.recv_timeout(super::MANAGED_STOP_TIMEOUT).ok());
    #[cfg(unix)]
    if let Some((digest, generation)) = &supervised.endpoint {
        crate::resident_endpoint::remove_exited_endpoint(&supervised.scope, digest, *generation);
    }
    record_supervised_exit(
        supervised,
        stderr,
        status.success(),
        status.code(),
        ran_for,
        child_process_id,
    );
}

#[cfg(test)]
#[path = "managed_resident_supervisor_hold_tests.rs"]
mod supervisor_hold_tests;
