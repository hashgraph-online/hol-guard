//! Retire published snapshots without letting an uncertain namespace update
//! authorize destruction of their only copy.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{Journal, Sweep, STAGING_PREFIX};
use crate::dropped;
use crate::record::{is_call_id, is_digest};
use crate::{unavailable, JournalError, Result};

const RETIRED_PREFIX: &str = ".retired-";

/// Leftovers past this many are waited for, so they cannot pile up.
const MAX_LEFTOVERS: usize = 4;

/// Removes a folder no record names, waiting at most `wait`. The removal goes
/// on while this process lives, and a later sweep finishes what is left.
fn remove_leftover(path: PathBuf, wait: Duration) {
    let (done, finished) = mpsc::channel();
    let removed = path.clone();
    let spawned = std::thread::Builder::new()
        .name("undo-journal-leftover".to_owned())
        .spawn(move || {
            dropped::remove(&removed);
            let _ = done.send(());
        });
    if spawned.is_ok() {
        let _ = finished.recv_timeout(wait);
    } else {
        dropped::remove(&path);
    }
}

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

fn sync_session(session: &Path) -> io::Result<()> {
    #[cfg(test)]
    tests::before_sync(session)?;
    File::open(session)?.sync_all()
}

fn rename_record(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(test)]
    tests::before_rename(from, to)?;
    fs::rename(from, to)
}

/// Atomically leave the published namespace before any recursive removal.
/// For a complete no-change snapshot this rename is the logical retirement.
/// Its bytes may only be removed after the session directory is synced.
pub(super) fn mark_retired(path: &Path) -> Result<PathBuf> {
    let invalid = || JournalError::Unavailable("cannot retire a call record");
    let call = path
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| is_call_id(name))
        .ok_or_else(invalid)?;
    let session = path.parent().ok_or_else(invalid)?;
    let retired = session.join(format!("{RETIRED_PREFIX}{call}"));
    if !absent(&retired) {
        return Err(invalid());
    }
    rename_record(path, &retired).map_err(unavailable("cannot retire a call record"))?;
    Ok(retired)
}

/// [`retire_published_call`] for a call that holds many copies: once its new
/// name is durable it is moved aside, and removed in the background.
pub(super) fn retire_many(path: &Path) -> Result<bool> {
    let retired = mark_retired(path)?;
    Ok(path.parent().is_some_and(|session| {
        sync_session(session).is_ok() && dropped::set_aside(&retired, session)
    }))
}

/// Whether physical cleanup is complete. After the atomic rename failure
/// to sync or remove is deferred cleanup, not a failed logical retirement.
pub(super) fn retire_published_call(path: &Path) -> Result<bool> {
    let retired = mark_retired(path)?;
    Ok(path
        .parent()
        .is_some_and(|session| sync_session(session).is_ok())
        && fs::remove_dir_all(retired).is_ok())
}

impl Journal {
    /// Cleans dead writers and committed retirements. Returns whether any retirement could
    /// not settle; expiry must retain group markers in that case.
    pub(crate) fn remove_staging(&self, _sweep: &Sweep, wait: Duration) -> Result<bool> {
        let mut unfinished = false;
        let mut leftovers = 0;
        let started = Instant::now();
        let mut leave = |path: PathBuf| {
            leftovers += 1;
            let wait = if leftovers > MAX_LEFTOVERS {
                Duration::MAX
            } else {
                wait.saturating_sub(started.elapsed())
            };
            remove_leftover(path, wait);
        };
        for path in self.abandoned(wait == Duration::MAX) {
            leave(path);
        }
        for entry in fs::read_dir(&self.sessions).map_err(unavailable("cannot read the journal"))? {
            let entry = entry.map_err(unavailable("cannot read the journal"))?;
            let Some(digest) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_digest(&digest) {
                continue;
            }
            let session = self.sessions.join(&digest);
            let Ok(listing) = fs::read_dir(&session) else {
                unfinished = true;
                continue;
            };
            for call in listing {
                let Ok(call) = call else {
                    unfinished = true;
                    continue;
                };
                let name = call.file_name();
                let Some(name) = name.to_str() else { continue };
                if name.strip_prefix(RETIRED_PREFIX).is_some_and(is_call_id) {
                    // One blocked sync or removal must not strand other sessions.
                    unfinished |=
                        sync_session(&session).is_err() || fs::remove_dir_all(call.path()).is_err();
                } else if name.strip_prefix(STAGING_PREFIX).is_some_and(is_call_id) {
                    leave(call.path());
                }
            }
            let _ = fs::remove_dir(session);
        }
        Ok(unfinished)
    }
}

#[cfg(test)]
#[path = "store_retirement_tests.rs"]
mod tests;
