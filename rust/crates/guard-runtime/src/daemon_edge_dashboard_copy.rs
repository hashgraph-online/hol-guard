//! Keep the dashboard in the Guard home for a daemon that outlives its launcher.
//!
//! A onefile launcher unpacks the dashboard into a temporary folder and
//! removes it on exit. A launcher that hands the start to a detached worker
//! exits without waiting, so the folder can be gone before the daemon pins
//! the dashboard, and every page then answers `dashboard_bundle_missing`
//! until the next restart. The launcher copies the files the daemon serves
//! here first, and the launch configuration names the copy.
//!
//! The copy is named by its content, and one already in place is compared
//! with the launcher's own files before it is used again. It sits in a folder
//! that follows the privacy rules of the kept runtime copy. Launchers take
//! turns in that folder, so none removes a copy another has just handed to
//! its daemon; one that waits too long writes a copy of its own. Every failure leaves the launch as it was.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use sha2::{Digest, Sha256};

use super::runtime_copy::{create_private_directory, private_root};
use super::PrivateOpen;
use crate::daemon_edge::reads::served_dashboard_files;
use crate::resident_state::{is_lock_contention, pause_for_lock_contention};

const PRIVATE_ROOT_NAME: &str = "dashboard-pages";
const LOCK_NAME: &str = ".lock";
/// A copy takes milliseconds; a start does not wait longer for another one.
const LOCK_LIMIT: Duration = Duration::from_secs(2);
/// The file whose modified time says when a copy was last handed out.
const LAST_USE: &str = "index.html";
/// A daemon reads its copy once, while it starts, so a copy for another
/// version, or one left half written, is unused well before this.
const IDLE_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);

/// The copy of the dashboard under `source` in `home`, or `None` when
/// `source` holds no whole dashboard or no private copy can be kept.
pub(crate) fn keep_dashboard(home: &Path, source: &Path) -> Option<PathBuf> {
    let files = served_dashboard_files(source)?;
    let root = private_root(home, PRIVATE_ROOT_NAME)?;
    let name = digest(&files);
    let kept = root.join(&name);
    let _turn = match take_turn(&root) {
        Ok(turn) => turn,
        Err(error) if is_lock_contention(&error) => {
            // Another launcher is still busy here and may replace or remove
            // the shared copy. No launcher replaces a copy under a name of
            // its own, and one this new is not idle.
            let own = root.join(format!("{name}-{}", super::random_hex(8)));
            return place(&root, &own, &files).ok().map(|()| own);
        }
        Err(_) => return None,
    };
    if !holds(&kept, &files) || mark_used(&kept).is_err() {
        // It is missing, it differs, or its page cannot be marked as used.
        place(&root, &kept, &files).ok()?;
    }
    remove_idle(&root, &name);
    Some(kept)
}

/// The folder's lock, held until the file is dropped.
fn take_turn(root: &Path) -> io::Result<File> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .private_mode()
        .no_follow()
        .open(root.join(LOCK_NAME))?;
    let deadline = Instant::now() + LOCK_LIMIT;
    loop {
        match fs2::FileExt::try_lock_exclusive(&lock) {
            Ok(()) => return Ok(lock),
            Err(error) if is_lock_contention(&error) && pause_for_lock_contention(deadline) => {}
            Err(error) => return Err(error),
        }
    }
}

fn mark_used(kept: &Path) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .no_follow()
        .open(kept.join(LAST_USE))?
        .set_modified(SystemTime::now())
}

fn digest(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut digest = Sha256::new();
    for (name, bytes) in files {
        digest.update(name.as_bytes());
        digest.update(b"\0");
        digest.update(Sha256::digest(bytes));
    }
    hex::encode(digest.finalize())
}

/// Whether `kept` is a folder, not a link to one, that serves exactly `files`.
fn holds(kept: &Path, files: &BTreeMap<String, Vec<u8>>) -> bool {
    fs::symlink_metadata(kept).is_ok_and(|metadata| metadata.is_dir())
        && served_dashboard_files(kept).as_ref() == Some(files)
}

/// Write the copy under a private name and rename it into place, so a daemon
/// never reads one that is partly written.
fn place(root: &Path, kept: &Path, files: &BTreeMap<String, Vec<u8>>) -> io::Result<()> {
    let staged = root.join(format!(".staged-{}", super::random_hex(8)));
    create_private_directory(&staged)?;
    let placed = write_files(&staged, files).and_then(|()| {
        if fs::symlink_metadata(kept).is_ok() {
            // It differs from the launcher's files, or it cannot be reused.
            fs::remove_dir_all(kept).or_else(|_| fs::remove_file(kept))?;
        }
        fs::rename(&staged, kept)
    });
    if placed.is_err() {
        let _ = fs::remove_dir_all(&staged);
    }
    placed
}

fn write_files(staged: &Path, files: &BTreeMap<String, Vec<u8>>) -> io::Result<()> {
    // A served name has its backslashes turned into slashes, so a file name
    // could otherwise lead out of the copy.
    let inside = |name: &String| {
        Path::new(name)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    };
    if !files.keys().all(inside) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (name, bytes) in files {
        let path = staged.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        // Not synced: a copy cut short by a crash differs from the launcher's
        // files and is replaced before it is used.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .private_mode()
            .no_follow()
            .open(&path)?
            .write_all(bytes)?;
    }
    Ok(())
}

/// Remove every other entry once it has been unused for a day.
fn remove_idle(root: &Path, keep: &str) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let (name, path) = (entry.file_name(), entry.path());
        if name == keep || name == LOCK_NAME {
            continue;
        }
        // An entry without a page is half written or not a copy.
        let idle = fs::symlink_metadata(path.join(LAST_USE))
            .or_else(|_| fs::symlink_metadata(&path))
            .and_then(|metadata| metadata.modified())
            .is_ok_and(|used| used.elapsed().is_ok_and(|age| age > IDLE_LIMIT));
        if idle {
            let _ = fs::remove_dir_all(&path).or_else(|_| fs::remove_file(&path));
        }
    }
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_dashboard_copy_tests.rs"]
mod tests;
