//! The journal's two lock files.
//!
//! `lock` is shared by every writer and restore and taken exclusively by
//! expiry. `restore.lock` is exclusive: one restore at a time, and a run that
//! settles waits for it before it drops copies a restore may still need.

use std::fs::File;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::{unavailable, JournalError, Result};

/// A shared hold on the journal: expiry waits until every pin is gone.
#[derive(Debug)]
pub struct Pin {
    _file: File,
}

/// The exclusive hold one restore runs under.
#[derive(Debug)]
pub(crate) struct RestoreGate {
    _file: File,
}

/// The exclusive hold expiry runs under.
#[derive(Debug)]
pub(crate) struct Sweep {
    _file: File,
}

fn open(path: &Path) -> Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
        .map_err(unavailable("cannot open the journal's lock"))
}

/// The lock file at `path`, held alone until it is dropped, or `None` while
/// anyone else holds it.
pub(crate) fn try_exclusive(path: &Path) -> Result<Option<File>> {
    let file = open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(_) => Err(JournalError::Unavailable("cannot lock the journal")),
    }
}

impl Pin {
    pub(crate) fn take(lock: &Path) -> Result<Self> {
        let file = open(lock)?;
        file.lock_shared()
            .map_err(unavailable("cannot lock the journal"))?;
        Ok(Self { _file: file })
    }
}

impl RestoreGate {
    pub(crate) fn take(lock: &Path) -> Result<Self> {
        let file = open(lock)?;
        file.lock()
            .map_err(unavailable("cannot lock the journal"))?;
        Ok(Self { _file: file })
    }
}

impl Sweep {
    /// The hold, or `None` while a run or a restore holds a pin.
    pub(crate) fn try_take(lock: &Path) -> Result<Option<Self>> {
        Ok(try_exclusive(lock)?.map(|file| Self { _file: file }))
    }
}
