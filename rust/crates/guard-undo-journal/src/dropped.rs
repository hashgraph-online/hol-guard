//! Kept copies that nothing needs any more, moved aside to be removed later.
//!
//! Removing the copies of a large project takes as many unlinks as it has
//! files, and a run has no reason to wait for them. A folder no record names
//! is renamed into `journal/v1/dropped/<id>` and removed from there, by a
//! thread of this process while it lives and by a background process after it
//! ([`Journal::remove_dropped`]). Nothing ever reads a folder that is there, so
//! removing one needs no hold on the journal, and two removers may meet.
//!
//! A few files are quicker to remove than to hand over, so callers only set
//! aside what holds more than [`REMOVED_AT_ONCE`].

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::locks::try_exclusive;
use crate::record::is_call_id;
use crate::store::{new_call_id, owner_only_dir, Journal};
use crate::Result;

/// Files a run removes itself rather than leaving them for later.
pub(crate) const REMOVED_AT_ONCE: usize = 256;

/// A folder set aside longer ago than this has lost its remover, so expiry
/// removes it.
const LEFT_TO_REMOVER: Duration = Duration::from_secs(15 * 60);

const DIRECTORY: &str = "dropped";
const LOCK: &str = "dropped.lock";
const ATTEMPTS: u32 = 5;

static PENDING: AtomicBool = AtomicBool::new(false);

/// Whether folders may still wait to be removed since this was last asked.
/// The caller then starts a process that calls [`Journal::remove_dropped`].
pub fn take_pending() -> bool {
    PENDING.swap(false, Ordering::AcqRel)
}

/// Removes `path`, which another remover may be removing too.
pub(crate) fn remove(path: &Path) -> bool {
    for attempt in 0..ATTEMPTS {
        match fs::remove_dir_all(path) {
            Ok(()) => return true,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => std::thread::sleep(Duration::from_millis(5) * attempt),
        }
    }
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == ErrorKind::NotFound)
}

/// Moves `path`, a folder of a call in `session`, out of the journal's records
/// and has it removed in the background. When it cannot be moved it is removed
/// here. Returns whether the folder is gone from `path`.
pub(crate) fn set_aside(path: &Path, session: &Path) -> bool {
    let Some(moved) = moved_aside(path, session) else {
        return remove(path);
    };
    PENDING.store(true, Ordering::Release);
    static REMOVER: OnceLock<Option<Sender<PathBuf>>> = OnceLock::new();
    let remover = REMOVER.get_or_init(|| {
        let (sender, folders) = channel::<PathBuf>();
        std::thread::Builder::new()
            .name("undo-journal-discard".to_owned())
            .spawn(move || {
                for folder in folders {
                    remove(&folder);
                }
            })
            .ok()
            .map(|_| sender)
    });
    if let Some(remover) = remover {
        // A folder the thread never gets to stays for the next remover.
        let _ = remover.send(moved);
    }
    true
}

fn moved_aside(path: &Path, session: &Path) -> Option<PathBuf> {
    let directory = session.parent()?.with_file_name(DIRECTORY);
    owner_only_dir(&directory).ok()?;
    let moved = directory.join(new_call_id().ok()?);
    fs::rename(path, &moved).is_ok().then_some(moved)
}

/// How long ago the folder `name` was set aside: its name starts with when.
fn age(name: &str) -> Duration {
    let made = name
        .split('-')
        .next()
        .and_then(|nanos| nanos.parse().ok())
        .map(Duration::from_nanos)
        .unwrap_or_default();
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .saturating_sub(made)
}

impl Journal {
    fn dropped_dir(&self) -> PathBuf {
        self.sessions_dir().with_file_name(DIRECTORY)
    }

    /// The folders set aside. Empty unless their directory is a real one that
    /// only this user can write.
    fn dropped(&self) -> Vec<(String, PathBuf)> {
        let directory = self.dropped_dir();
        let safe = fs::symlink_metadata(&directory).is_ok_and(|meta| {
            meta.is_dir()
                && meta.uid() == nix::unistd::geteuid().as_raw()
                && meta.mode() & 0o022 == 0
        });
        if !safe {
            return Vec::new();
        }
        let Ok(entries) = fs::read_dir(&directory) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_str()?.to_owned();
                is_call_id(&name).then(|| (name, entry.path()))
            })
            .collect()
    }

    /// The folders a run has to remove itself: those whose remover is long
    /// gone. The rest are left pending.
    pub(crate) fn abandoned(&self) -> Vec<PathBuf> {
        let (mine, later): (Vec<_>, Vec<_>) = self
            .dropped()
            .into_iter()
            .partition(|(name, _)| age(name) > LEFT_TO_REMOVER);
        if !later.is_empty() {
            PENDING.store(true, Ordering::Release);
        }
        mine.into_iter().map(|(_, path)| path).collect()
    }

    /// Removes every folder set aside before it returns, for a run short of
    /// space. Another process may be removing them too.
    pub(crate) fn remove_dropped_now(&self) {
        for (_, path) in self.dropped() {
            remove(&path);
        }
    }

    /// Removes every folder set aside, until none is left or none can be
    /// removed. Returns at once when another process is already doing so.
    pub fn remove_dropped(&self) -> Result<()> {
        let Some(_only) = try_exclusive(&self.dropped_dir().with_file_name(LOCK))? else {
            return Ok(());
        };
        loop {
            let folders = self.dropped();
            let removed = folders.iter().filter(|(_, path)| remove(path)).count();
            if removed == 0 {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
#[path = "dropped_tests.rs"]
mod tests;
