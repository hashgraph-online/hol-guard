//! Which directories a snapshot keeps whole.
//!
//! The snapshot walk notes every entry first and keeps nothing. A directory
//! is kept whole, as one tree clone (see [`crate::trees`]), when everything
//! under it is kept: no rebuildable directory the walk left out, no socket
//! or pipe, and nothing outside a scoped snapshot's named paths. Such a
//! directory is "clean". Each clean directory whose parent is not clean is
//! cloned once; every file under it names its place in that clone. Files
//! directly in a directory that is not clean are cloned one at a time, and so
//! is every file of a tree whose clone failed. Many of them share one tree.

use std::collections::{HashMap, HashSet};
use std::fs::DirBuilder;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use nix::fcntl::{openat, OFlag, AT_FDCWD};
use nix::sys::stat::{fstat, Mode};

use crate::at::{self, Kind};
use crate::capture::Capture;
use crate::dropped::REMOVED_AT_ONCE;
use crate::record::{components, encode, Prior};
use crate::sharing::{self, open_parent_cached, Cloned, Wanted, WantedTree};
use crate::trees;
use crate::{unavailable, JournalError, Result};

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

/// Where the files outside every tree go. Many go together into one tree,
/// which a settled run drops in one step. A few are as quick to remove one at
/// a time.
struct Loose {
    together: Option<(String, PathBuf)>,
    next: usize,
}

impl Loose {
    fn new(capture: &mut Capture<'_>, files: usize) -> Self {
        let together = (files > REMOVED_AT_ONCE)
            .then(|| capture.writer.new_tree())
            .filter(|(_, tree)| DirBuilder::new().mode(0o700).create(tree).is_ok());
        Self { together, next: 0 }
    }

    /// The next file's blob name and the path to write it at.
    fn place(&mut self, capture: &mut Capture<'_>) -> (String, PathBuf) {
        let Some((name, tree)) = &self.together else {
            return capture.writer.new_blob();
        };
        let number = self.next.to_string();
        self.next += 1;
        (
            trees::file_in_tree(name, number.as_bytes()),
            tree.join(number),
        )
    }

    /// No kept file would name an unused tree, so it goes now.
    fn finish(self) {
        if let Some((_, tree)) = self.together {
            let _ = std::fs::remove_dir(tree);
        }
    }
}

/// Clones `files`, in order. Empty when files cannot be cloned.
fn clone_files(
    capture: &mut Capture<'_>,
    files: &[Vec<u8>],
    loose: &mut Loose,
    root: BorrowedFd<'_>,
) -> Result<Vec<(Cloned, String)>> {
    if !capture.clones() {
        return Ok(Vec::new());
    }
    let (names, files): (Vec<String>, Vec<Wanted<'_>>) = files
        .iter()
        .map(|path| {
            let (name, target) = loose.place(capture);
            (name, Wanted { path, target })
        })
        .unzip();
    let cloned = sharing::clone_files(root, &files, capture.deadline())?;
    Ok(cloned.into_iter().zip(names).collect())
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

    /// Keeps every entry, in walk order. Returns the files that were gone by
    /// then: nothing is kept of those, as if the walk had not met them.
    pub(crate) fn keep(
        self,
        capture: &mut Capture<'_>,
        root: BorrowedFd<'_>,
    ) -> Result<HashSet<Vec<u8>>> {
        let trees = if capture.clones() {
            self.clone_trees(capture, root)?
        } else {
            HashMap::new()
        };
        let mut gone = self.verify_trees(capture, &trees, root)?;
        let files = self.loose(&trees);
        let mut loose = Loose::new(capture, files.len());
        let mut cloned = clone_files(capture, &files, &mut loose, root)?.into_iter();
        let mut parent: Option<(Vec<u8>, OwnedFd)> = None;
        for (path, entry) in self.entries {
            let prior = match entry {
                Entry::Ready(prior) => Some(prior),
                Entry::File { mode, len } => match tree_of(&trees, &path) {
                    Some(blob) => {
                        (!gone.contains(&path)).then_some(Prior::File { mode, len, blob })
                    }
                    None => match cloned.next() {
                        Some((Cloned::Kept(len), blob)) => Some(Prior::File { mode, len, blob }),
                        Some((Cloned::Gone, _)) => None,
                        Some((Cloned::Not, _)) | None => {
                            capture.check_time()?;
                            let dir = open_parent_cached(&mut parent, root, &path)?;
                            let place = loose.place(capture);
                            capture.keep_file(dir, &path, mode, place)?
                        }
                    },
                },
            };
            match prior {
                Some(prior) => capture.writer.keep(&path, prior),
                None => {
                    gone.insert(path);
                }
            }
        }
        loose.finish();
        capture.check_time()?;
        Ok(gone)
    }

    /// Every file outside `trees`, in walk order.
    fn loose(&self, trees: &HashMap<Vec<u8>, String>) -> Vec<Vec<u8>> {
        self.entries
            .iter()
            .filter(|(path, entry)| {
                matches!(entry, Entry::File { .. })
                    && !ancestors(path).any(|dir| trees.contains_key(dir))
            })
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// A clone is only a candidate backup until every planned descendant has
    /// been verified and no unexpected descendant exists. Otherwise a changed
    /// workspace could publish an unusable reference or keep unrelated bytes.
    /// Returns the planned files that were gone before their clone was made.
    fn verify_trees(
        &self,
        capture: &Capture<'_>,
        trees: &HashMap<Vec<u8>, String>,
        root: BorrowedFd<'_>,
    ) -> Result<HashSet<Vec<u8>>> {
        let mut gone = HashSet::new();
        if trees.is_empty() {
            return Ok(gone);
        }
        let expected: HashMap<&[u8], &Entry> = self
            .entries
            .iter()
            .map(|(p, entry)| (p.as_slice(), entry))
            .collect();
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for (path, _) in &self.entries {
            capture.check_time()?;
            if let Some(tree) = ancestors(path).find_map(|dir| trees.get(dir)) {
                *counts.entry(tree.as_str()).or_default() += 1;
            }
        }
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_DIRECTORY;
        for (dir, name) in trees {
            capture.check_time()?;
            let tree = openat(
                AT_FDCWD,
                &capture.writer.blobs_dir().join(name),
                flags,
                Mode::empty(),
            )
            .map_err(unavailable("cannot open a staging clone"))?;
            let found = verify_directory(capture, &tree, dir, &expected)?;
            let planned = counts.get(name.as_str()).copied().unwrap_or(0);
            if planned == found {
                continue;
            }
            let missing = self.gone_from(capture, dir, &tree, root)?;
            let agrees = found + missing.len() == planned;
            gone.extend(missing);
            if !agrees {
                return Err(JournalError::Unavailable(
                    "a staging clone differs from its capture plan",
                ));
            }
        }
        capture.check_time()?;
        Ok(gone)
    }

    /// The planned files under `dir` that neither its clone `tree` nor the
    /// workspace holds.
    fn gone_from(
        &self,
        capture: &Capture<'_>,
        dir: &[u8],
        tree: &OwnedFd,
        root: BorrowedFd<'_>,
    ) -> Result<Vec<Vec<u8>>> {
        let absent = |base: BorrowedFd<'_>, path: &[u8]| -> Result<bool> {
            let parts = components(path)
                .ok_or(JournalError::Unavailable("a walked path is not relative"))?;
            let parent = at::open_parent(base, &parts)
                .map_err(unavailable("cannot read a writable root"))?;
            let (Some(parent), Some(leaf)) = (parent, parts.last()) else {
                return Ok(false);
            };
            Ok(at::stat(parent.as_fd(), leaf)
                .map_err(unavailable("cannot read a writable root"))?
                .is_none())
        };
        let mut gone = Vec::new();
        for (path, entry) in &self.entries {
            if !matches!(entry, Entry::File { .. }) || !ancestors(path).any(|up| up == dir) {
                continue;
            }
            capture.check_time()?;
            let inner = if dir.is_empty() {
                path.as_slice()
            } else {
                &path[dir.len() + 1..]
            };
            if absent(tree.as_fd(), inner)? && absent(root, path)? {
                gone.push(path.clone());
            }
        }
        Ok(gone)
    }

    /// Clones each clean directory whose parent is not clean, and returns
    /// the blob name of each that cloned.
    fn clone_trees(
        &self,
        capture: &mut Capture<'_>,
        root: BorrowedFd<'_>,
    ) -> Result<HashMap<Vec<u8>, String>> {
        let mut names = Vec::new();
        let mut wanted = Vec::new();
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
            let (name, target) = capture.writer.new_tree();
            names.push(name);
            wanted.push(WantedTree {
                path: dir,
                ino: *ino,
                target,
            });
        }
        let cloned = sharing::clone_trees(root, &wanted, capture.deadline())?;
        capture.check_time()?;
        Ok(wanted
            .iter()
            .zip(names)
            .zip(cloned)
            .filter(|(_, cloned)| *cloned)
            .map(|((dir, name), _)| (dir.path.to_vec(), name))
            .collect())
    }
}

/// Verifies the clone's contents through descriptors, without following a link
/// or accepting an unplanned path. Every listed regular file must be readable
/// by its owner and have the size the capture recorded. Every directory must remain
/// removable during settling. A missing entry is caught by the total count.
fn verify_directory(
    capture: &Capture<'_>,
    dir: &OwnedFd,
    prefix: &[u8],
    expected: &HashMap<&[u8], &Entry>,
) -> Result<usize> {
    let stat = fstat(dir.as_fd()).map_err(unavailable("cannot inspect a staging clone"))?;
    if at::mode(&stat) & 0o700 != 0o700 {
        return Err(JournalError::Unavailable(
            "a staging clone differs from its capture plan",
        ));
    }
    // The listing is closed before any child is opened, so verification holds
    // one descriptor per level, as the capture walk does.
    let entries = crate::listing::entries(dir, Some(capture.deadline()))?;
    let mut count = 0;
    for listed in &entries {
        capture.check_time()?;
        let leaf = listed.name.as_slice();
        let mut path = prefix.to_vec();
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(leaf);
        let mismatch =
            || JournalError::Unavailable("a staging clone differs from its capture plan");
        match expected.get(path.as_slice()).ok_or_else(mismatch)? {
            Entry::File { len, .. } => {
                // Looked at, not opened: on macOS an open costs several
                // times a stat, and a large workspace spent its whole time
                // budget here. The owner read bit stands in for the open.
                let seen = listed
                    .look(dir.as_fd())
                    .map_err(unavailable("cannot inspect a cloned file"))?
                    .ok_or_else(mismatch)?;
                if seen.kind != Kind::File || seen.len != *len {
                    return Err(mismatch());
                }
                if seen.mode & 0o400 == 0 {
                    return Err(JournalError::Unavailable("cannot open a cloned file"));
                }
            }
            Entry::Ready(Prior::Dir { .. }) => {
                let child = at::open_dir(dir.as_fd(), leaf)
                    .map_err(unavailable("cannot open a cloned directory"))?;
                count += verify_directory(capture, &child, &path, expected)?;
            }
            Entry::Ready(Prior::Link { target }) => {
                let actual = at::read_link(dir.as_fd(), leaf)
                    .map_err(unavailable("cannot read a cloned link"))?;
                if encode(&actual) != *target {
                    return Err(mismatch());
                }
            }
            _ => return Err(mismatch()),
        }
        count += 1;
    }
    Ok(count)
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

#[cfg(test)]
#[path = "tree_plan_tests.rs"]
mod tests;
