//! Which directories a snapshot keeps whole.
//!
//! The snapshot walk notes every entry first and keeps nothing. A directory
//! is kept whole, as one tree clone (see [`crate::trees`]), when everything
//! under it is kept: no rebuildable directory the walk left out, no socket
//! or pipe, and nothing outside a scoped snapshot's named paths. Such a
//! directory is "clean". Each clean directory whose parent is not clean is
//! cloned once; every file under it names its place in that clone. Files
//! directly in a directory that is not clean are kept one at a time, as
//! before, and so is every file of a tree whose clone failed.

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use crate::at;
use crate::capture::Capture;
use crate::record::{components, Prior};
use crate::trees;
use crate::{unavailable, Result};

/// One walked entry, in walk order.
enum Entry {
    /// A regular file, kept once the plan knows where.
    File { mode: u32, len: u64 },
    /// A directory or a link, kept as it is.
    Ready(Prior),
}

/// What a snapshot walk saw, before anything is kept.
#[derive(Default)]
pub(crate) struct Plan {
    entries: Vec<(Vec<u8>, Entry)>,
    /// Every directory the walk entered, the root (the empty path) first,
    /// each before its children, with the inode the walk saw.
    dirs: Vec<(Vec<u8>, u64)>,
    /// Directories that are not clean.
    dirty: HashSet<Vec<u8>>,
    /// Directories with a regular file somewhere under them. Only these are
    /// cloned: a tree no kept file names would never be removed.
    holds_files: HashSet<Vec<u8>>,
}

/// Each directory above `path`, the root (the empty path) included.
fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let cuts = path
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'/')
        .map(|(cut, _)| cut);
    std::iter::once(&path[..0]).chain(cuts.map(move |cut| &path[..cut]))
}

impl Plan {
    pub(crate) fn new(root_ino: u64) -> Plan {
        Plan {
            dirs: vec![(Vec::new(), root_ino)],
            ..Plan::default()
        }
    }

    pub(crate) fn file(&mut self, path: &[u8], mode: u32, len: u64) {
        mark_up(&mut self.holds_files, path);
        self.entries
            .push((path.to_vec(), Entry::File { mode, len }));
    }

    pub(crate) fn dir(&mut self, path: &[u8], ino: u64, prior: Prior) {
        // A clone keeps the directory's mode, and the journal could not
        // remove what it holds: such a directory's files are kept one by one.
        if matches!(prior, Prior::Dir { mode } if mode & 0o700 != 0o700) {
            self.partial(path);
        }
        self.dirs.push((path.to_vec(), ino));
        self.entries.push((path.to_vec(), Entry::Ready(prior)));
    }

    pub(crate) fn link(&mut self, path: &[u8], prior: Prior) {
        self.entries.push((path.to_vec(), Entry::Ready(prior)));
    }

    /// `path` is left out of the snapshot: no directory above it is clean.
    pub(crate) fn left_out(&mut self, path: &[u8]) {
        mark_up(&mut self.dirty, path);
    }

    /// The directory `dir` holds entries the snapshot leaves out.
    pub(crate) fn partial(&mut self, dir: &[u8]) {
        if self.dirty.insert(dir.to_vec()) && !dir.is_empty() {
            self.left_out(dir);
        }
    }

    /// Keeps every entry, in walk order.
    pub(crate) fn keep(self, capture: &mut Capture<'_>, root: BorrowedFd<'_>) -> Result<()> {
        let trees = if capture.clones() {
            self.clone_trees(capture, root)?
        } else {
            HashMap::new()
        };
        let mut parent: Option<(Vec<u8>, OwnedFd)> = None;
        for (path, entry) in self.entries {
            let prior = match entry {
                Entry::Ready(prior) => prior,
                Entry::File { mode, len } => match tree_of(&trees, &path) {
                    Some(blob) => Prior::File { mode, len, blob },
                    None => {
                        capture.check_time()?;
                        let dir = open_parent_cached(&mut parent, root, &path)?;
                        capture.keep_file(dir, &path, mode)?
                    }
                },
            };
            capture.writer.keep(&path, prior);
        }
        capture.check_time()
    }

    /// Clones each clean directory whose parent is not clean, and returns
    /// the blob name of each that cloned.
    fn clone_trees(
        &self,
        capture: &mut Capture<'_>,
        root: BorrowedFd<'_>,
    ) -> Result<HashMap<Vec<u8>, String>> {
        let mut cloned = HashMap::new();
        for (dir, ino) in &self.dirs {
            if self.dirty.contains(dir) || !self.holds_files.contains(dir) {
                continue;
            }
            let top = dir.is_empty()
                || ancestors(dir)
                    .last()
                    .is_some_and(|up| self.dirty.contains(up));
            if !top {
                continue;
            }
            capture.check_time()?;
            let Some(fd) = trees::open_same_dir(root, dir, *ino) else {
                continue;
            };
            let (name, target) = capture.writer.new_tree();
            if trees::clone_tree(fd.as_fd(), &target) {
                cloned.insert(dir.clone(), name);
            } else {
                let _ = std::fs::remove_dir_all(&target);
            }
        }
        capture.check_time()?;
        Ok(cloned)
    }
}

/// Adds each directory above `path` to `marked`, nearest first: one already
/// there had its own ancestors added with it, so the walk up stops there.
fn mark_up(marked: &mut HashSet<Vec<u8>>, path: &[u8]) {
    let above: Vec<&[u8]> = ancestors(path).collect();
    for dir in above.into_iter().rev() {
        if !marked.insert(dir.to_vec()) {
            break;
        }
    }
}

/// The blob name of the file at `path` when a tree above it was cloned.
fn tree_of(trees: &HashMap<Vec<u8>, String>, path: &[u8]) -> Option<String> {
    if trees.is_empty() {
        return None;
    }
    ancestors(path).find_map(|dir| {
        let tree = trees.get(dir)?;
        let inner = if dir.is_empty() {
            path
        } else {
            &path[dir.len() + 1..]
        };
        Some(trees::file_in_tree(tree, inner))
    })
}

/// The directory holding `path`, reopened from the root without following
/// a link. Files of one directory come together in walk order, so the last
/// one opened is kept.
fn open_parent_cached<'p>(
    cache: &'p mut Option<(Vec<u8>, OwnedFd)>,
    root: BorrowedFd<'_>,
    path: &[u8],
) -> Result<BorrowedFd<'p>> {
    let up = ancestors(path).last().unwrap_or_default().to_vec();
    if cache.as_ref().is_none_or(|(dir, _)| *dir != up) {
        let parts = components(path).ok_or(crate::JournalError::Unavailable(
            "a walked path is not relative",
        ))?;
        let fd = at::open_parent(root, &parts)
            .map_err(unavailable("cannot read a writable root"))?
            .ok_or(crate::JournalError::Unavailable(
                "a walked directory is gone",
            ))?;
        *cache = Some((up, fd));
    }
    cache
        .as_ref()
        .map(|(_, fd)| fd.as_fd())
        .ok_or(crate::JournalError::Unavailable(
            "a walked directory is gone",
        ))
}

#[cfg(test)]
#[path = "tree_plan_tests.rs"]
mod tests;
