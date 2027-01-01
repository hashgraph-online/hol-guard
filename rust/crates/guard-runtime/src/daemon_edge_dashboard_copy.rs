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
//! that follows the privacy rules of the kept runtime copy. Every failure
//! leaves the launch as it was.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::runtime_copy::{create_private_directory, private_root};
use super::PrivateOpen;
use crate::daemon_edge::reads::served_dashboard_files;

const PRIVATE_ROOT_NAME: &str = "dashboard-pages";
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
    if !holds(&kept, &files) {
        place(&root, &kept, &files).ok()?;
    }
    remove_idle(&root, &name);
    Some(kept)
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
            // It differs from the launcher's files, or it is not a folder.
            fs::remove_dir_all(kept).or_else(|_| fs::remove_file(kept))?;
        }
        fs::rename(&staged, kept)
    });
    if placed.is_err() {
        let _ = fs::remove_dir_all(&staged);
        // Another launcher may have placed the same copy first.
        if holds(kept, files) {
            return Ok(());
        }
    }
    placed
}

fn write_files(staged: &Path, files: &BTreeMap<String, Vec<u8>>) -> io::Result<()> {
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

/// Remove every other entry once it has been idle for a day.
fn remove_idle(root: &Path, keep: &str) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let idle = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .is_ok_and(|modified| modified.elapsed().is_ok_and(|age| age > IDLE_LIMIT));
        if idle && entry.file_name() != keep {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_dashboard_copy_tests.rs"]
mod tests;
