//! Copies a live tree into the private folder a run reads.
//!
//! The tree is listed on one thread, which makes the folders; its files are
//! then copied by a few, because opening, checking and writing each of a few
//! thousand small files is what takes the time.
use super::REPARSE_POINT;
use crate::bound_fs::{self, Directory};
use crate::windows::tree_files::{self, Bytes};
use guard_runtime_windows_process::PackageStores;
use std::fs::{self, File};
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

pub(super) struct Limits<'a> {
    pub withhold: &'a dyn Fn(&Path) -> bool,
    pub linked: Linked,
    pub max_entries: usize,
    pub max_bytes: usize,
}

/// How the copy treats a file with more than one directory entry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Linked {
    /// A workspace file with a second directory entry may be another name for
    /// a withheld one, such as a hardlink to `.env`, so it is left out.
    Skip,
    /// Refused by the bound read.
    Refuse,
    /// An installed environment: package installers such as uv hard-link
    /// files between their cache and every environment. Such a file is copied
    /// only when each of its names is in a cache archive or an environment's
    /// install folders; any other linked file is left out.
    PackageStores,
}

#[derive(Default)]
pub(super) struct Budget {
    pub entries: usize,
    pub bytes: usize,
    stores: PackageStores,
}

pub(super) fn budget_exceeded() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "read-only snapshot budget exceeded",
    )
}

/// Links and other reparse points are never followed into the snapshot.
pub(super) fn copy_tree(
    source: &Directory,
    relative: &Path,
    target: &Path,
    run: &Limits<'_>,
    budget: &mut Budget,
) -> io::Result<()> {
    let mut files = Vec::new();
    list(source, relative, target, run, budget, &mut files)?;
    copy_files(source, target, &files, run, budget)?;
    source.verify()
}

/// Makes the folders below `relative` in `target` and names the files to copy.
fn list(
    source: &Directory,
    relative: &Path,
    target: &Path,
    run: &Limits<'_>,
    budget: &mut Budget,
    files: &mut Vec<PathBuf>,
) -> io::Result<()> {
    let remaining = run.max_entries.saturating_sub(budget.entries);
    for (name, metadata) in source.listed(relative, remaining)? {
        let child = if relative == Path::new(".") {
            PathBuf::from(&name)
        } else {
            relative.join(&name)
        };
        if (run.withhold)(&child) {
            continue;
        }
        budget.entries += 1;
        if budget.entries > run.max_entries {
            return Err(budget_exceeded());
        }
        // Only sorts the entry: a stale answer is safe, because directories
        // are listed and files are read through bound opens that refuse links.
        if metadata.file_type().is_symlink() || metadata.file_attributes() & REPARSE_POINT != 0 {
            continue;
        }
        if metadata.is_dir() {
            fs::create_dir(target.join(&child))?;
            list(source, &child, target, run, budget, files)?;
        } else if metadata.is_file() {
            files.push(child);
        }
    }
    Ok(())
}

/// What the copying threads share.
struct Shared<'a> {
    linked: Linked,
    bytes: Bytes,
    stores: Mutex<&'a mut PackageStores>,
}

fn copy_files(
    source: &Directory,
    target: &Path,
    files: &[PathBuf],
    run: &Limits<'_>,
    budget: &mut Budget,
) -> io::Result<()> {
    let shared = Shared {
        linked: run.linked,
        bytes: Bytes::new(budget.bytes, run.max_bytes),
        stores: Mutex::new(&mut budget.stores),
    };
    let copied = tree_files::each(files, |child| {
        copy_file(source, child, &target.join(child), &shared)
    });
    budget.bytes = shared.bytes.used();
    copied.map(|_| ())
}

/// Copies the file `path` below `source` through one bound open. Links are
/// judged on the open handle before any byte is read, so a file that is left
/// out never counts against the byte budget.
fn copy_file(
    source: &Directory,
    path: &Path,
    destination: &Path,
    shared: &Shared<'_>,
) -> io::Result<()> {
    let mut file: File = source.open_below(path)?;
    if !guard_runtime_windows_process::is_single_link_handle(&file)? {
        let held = match shared.linked {
            Linked::Skip => false,
            Linked::Refuse => return Err(bound_fs::changed()),
            Linked::PackageStores => shared
                .stores
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .hold_every_link(&source.path().join(path))?,
        };
        if !held {
            return Ok(());
        }
    }
    // The handle shares no writing, so the size it has now is the one copied.
    let size = usize::try_from(file.metadata()?.len()).map_err(|_| budget_exceeded())?;
    if !shared.bytes.take(size) {
        return Err(budget_exceeded());
    }
    match bound_fs::copy_executable(&mut file, size, destination) {
        // Two names that differ only in case, from a case-sensitive folder:
        // the copy holds one of them.
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        copied => copied,
    }
}

#[cfg(test)]
#[path = "readonly_copy_tests.rs"]
mod tests;
