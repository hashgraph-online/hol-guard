//! The shared storage gate the evidence store holds around one store call,
//! ported from `store_storage_gate` rather than called through Python.

use std::fs::File;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use fs2::FileExt;

/// `store_storage_gate._GATE_FILE_NAME`.
pub(crate) const STORAGE_GATE_FILE_NAME: &str = "storage-access.lock";
pub(super) const QUARANTINE_PENDING_FILE: &str = "guard.db.quarantine-pending";
/// `hold_storage_gate` retries a contended gate on this interval
/// (`time.sleep(0.01)`).
const GATE_POLL: Duration = Duration::from_millis(10);

/// A held storage gate, released when it drops.
///
/// Closing the handle also releases the lock, but Windows documents that
/// release as happening at some later point. Unlocking first makes the
/// release immediate and puts it where a reader can see it.
#[derive(Debug)]
pub(crate) struct StorageGateHold(File);

impl StorageGateHold {
    /// A shared hold on an already opened gate, taken once without waiting.
    pub(crate) fn try_shared(gate: File, guard_home: &Path) -> Result<Self, io::Error> {
        FileExt::try_lock_shared(&gate)?;
        Self(gate).require_complete_quarantine(guard_home)
    }

    fn require_complete_quarantine(self, guard_home: &Path) -> io::Result<Self> {
        match std::fs::symlink_metadata(guard_home.join(QUARANTINE_PENDING_FILE)) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(self),
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Guard storage quarantine is pending",
            )),
        }
    }
}

impl Drop for StorageGateHold {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

/// `hold_storage_gate(guard_home)` — a shared hold that waits for an
/// exclusive maintenance hold to end, creating the gate file when the home has
/// never taken one.
///
/// The daemon's hook path takes this gate try-once on a file that must already
/// exist, because a hook that cannot have it immediately defers to the daemon.
/// The writer has nothing to defer to, so it waits like Python does.
pub(crate) fn hold_storage_gate(
    guard_home: &Path,
    wait: Duration,
) -> Result<StorageGateHold, io::Error> {
    let gate = open_storage_file(&guard_home.join(STORAGE_GATE_FILE_NAME), true)?;
    let deadline = Instant::now() + wait;
    loop {
        match FileExt::try_lock_shared(&gate) {
            Ok(()) => return StorageGateHold(gate).require_complete_quarantine(guard_home),
            Err(error) if Instant::now() >= deadline => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for the Guard storage gate: {error}"),
                ))
            }
            Err(_) => std::thread::sleep(GATE_POLL),
        }
    }
}

/// Only an actual lock collision may consume another launch approval poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageGatePollError {
    Busy,
    Unavailable,
}

fn definite_lock_contention(error: &io::Error) -> bool {
    // fs2 exposes the platform's raw flock/LockFileEx contention code.
    // A synthesized WouldBlock (notably quarantine) is not contention.
    error.raw_os_error().is_some()
        && error.raw_os_error() == fs2::lock_contended_error().raw_os_error()
}

/// The launch approval poll has a bounded wait and must distinguish a
/// recoverable lock collision from a quarantine or storage failure. Keep the
/// existing io::Result gate contract for other callers unchanged.
pub(crate) fn hold_launch_approval_storage_gate(
    guard_home: &Path,
    wait: Duration,
) -> Result<StorageGateHold, StorageGatePollError> {
    let gate = open_storage_file(&guard_home.join(STORAGE_GATE_FILE_NAME), true)
        .map_err(|_| StorageGatePollError::Unavailable)?;
    if !gate
        .metadata()
        .map_err(|_| StorageGatePollError::Unavailable)?
        .is_file()
    {
        return Err(StorageGatePollError::Unavailable);
    }
    let deadline = Instant::now()
        .checked_add(wait)
        .ok_or(StorageGatePollError::Unavailable)?;
    loop {
        match FileExt::try_lock_shared(&gate) {
            Ok(()) => {
                return StorageGateHold(gate)
                    .require_complete_quarantine(guard_home)
                    .map_err(|_| StorageGatePollError::Unavailable);
            }
            Err(error) if definite_lock_contention(&error) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(StorageGatePollError::Busy);
                }
                std::thread::sleep(GATE_POLL.min(remaining));
            }
            Err(_) => return Err(StorageGatePollError::Unavailable),
        }
    }
}

#[cfg(all(test, any(unix, windows)))]
mod launch_poll_tests {
    use super::*;

    #[test]
    fn only_raw_file_lock_contention_is_retryable() {
        assert!(definite_lock_contention(&fs2::lock_contended_error()));
        for kind in [
            io::ErrorKind::WouldBlock,
            io::ErrorKind::TimedOut,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotFound,
        ] {
            assert!(!definite_lock_contention(&io::Error::new(
                kind,
                "synthetic non-lock failure",
            )));
        }
    }
}

/// Inspect the current store while preventing cooperating writers and recovery
/// from changing it. The drain must never wait for or create this gate.
pub(crate) fn try_exclusive_storage_gate(guard_home: &Path) -> io::Result<StorageGateHold> {
    try_recovery_storage_gate(guard_home)?.require_complete_quarantine(guard_home)
}

/// Recovery resumes the move recorded by the pending marker while locked.
pub(crate) fn try_recovery_storage_gate(guard_home: &Path) -> io::Result<StorageGateHold> {
    hold_recovery_storage_gate(guard_home, Instant::now())
}

pub(super) fn hold_recovery_storage_gate(
    guard_home: &Path,
    deadline: Instant,
) -> io::Result<StorageGateHold> {
    let gate = open_storage_file(&guard_home.join(STORAGE_GATE_FILE_NAME), false)?;
    if !gate.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    loop {
        match FileExt::try_lock_exclusive(&gate) {
            Ok(()) => return Ok(StorageGateHold(gate)),
            Err(error)
                if error.raw_os_error() == fs2::lock_contended_error().raw_os_error()
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(
                    GATE_POLL.min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            Err(error) => return Err(error),
        }
    }
}

/// The gate opened without following a link at the leaf, created private when
/// it is not there yet.
#[cfg(unix)]
pub(super) fn open_storage_file(path: &Path, create: bool) -> Result<File, io::Error> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// Python takes the same whole-file `LockFileEx` range, shared or exclusive,
/// so a shared hold here coexists with Python's shared holds and waits only
/// for an exclusive one.
#[cfg(windows)]
pub(super) fn open_storage_file(path: &Path, create: bool) -> Result<File, io::Error> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the Guard storage gate is not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
pub(super) fn open_storage_file(_path: &Path, _create: bool) -> Result<File, io::Error> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the Guard storage gate needs file locking",
    ))
}
