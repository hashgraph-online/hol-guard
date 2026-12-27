//! A file with more than one name is normally not granted: another name may be
//! a credential, and the grant would let the box read it under this one. A
//! system library is the exception that only root can make. Without it, one
//! extra link to the C library stops every contained run on the machine.
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The system folders in which a file with several names can still be granted.
const SEALED_ROOTS: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/share",
    "/usr/local/lib",
];

/// The system folders whose content only root can place.
pub(super) fn sealed_roots() -> Vec<PathBuf> {
    SEALED_ROOTS.iter().map(PathBuf::from).collect()
}

/// Whether `path` is under one of the sealed system folders, and `mode` says it
/// is readable by every user and writable by its owner alone.
pub(super) fn published(path: &Path, mode: u32) -> bool {
    SEALED_ROOTS.iter().any(|root| path.starts_with(root)) && mode & 0o022 == 0 && mode & 0o004 != 0
}

/// What the check needs to know about one name, read without following a link.
#[derive(Clone, Copy)]
pub(super) struct Entry {
    pub directory: bool,
    pub file: bool,
    pub uid: u32,
    pub mode: u32,
}

/// Whether only root could have put a file at `path`: the file and every folder
/// above it belong to root and nobody else can write to them. An access list
/// that gives a named user write access shows in the group bits, so it fails.
pub(super) fn only_root_places(path: &Path, entry: impl Fn(&Path) -> Option<Entry>) -> bool {
    let sealed = |found: Entry| found.uid == 0 && found.mode & 0o022 == 0;
    entry(path).is_some_and(|file| file.file && sealed(file) && published(path, file.mode))
        && path
            .ancestors()
            .skip(1)
            .all(|folder| entry(folder).is_some_and(|found| found.directory && sealed(found)))
}

fn on_disk(path: &Path) -> Option<Entry> {
    let metadata: Metadata = std::fs::symlink_metadata(path).ok()?;
    Some(Entry {
        directory: metadata.is_dir(),
        file: metadata.is_file(),
        uid: metadata.uid(),
        mode: metadata.mode(),
    })
}

/// Whether discovery may grant the file at `path`, which has `links` names.
pub(super) fn grantable(path: &Path, links: impl Into<u64>) -> bool {
    links.into() == 1u64 || only_root_places(path, on_disk)
}

#[cfg(test)]
#[path = "system_links_tests.rs"]
mod tests;
