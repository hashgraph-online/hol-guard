//! Which whole system folders one read rule can grant.
//!
//! The walk looks at every file of a system folder. When it finds that every file below a folder
//! would be granted, and that only root can change the folder or anything in it, one rule for the
//! folder grants exactly what one rule for each file would. Anything the walk leaves out, or that
//! another account could change, keeps every folder above it on one rule for each file.
//!
//! The rule holds for the whole run, so it also covers what root adds to or replaces in such a
//! folder while the run goes on, as a package update does. A rule for each file would not. That is
//! accepted: only root can do it, every user of the machine may read the folder, and a program
//! outside the box would see the same. A file there with several names is accepted for the same
//! reason (see `system_links`): only root can have placed it, and no other account can write to it
//! under any of its names.
use super::paths::Grant;
use guard_command::restricted_pytest::venv_record::VenvRecords;
#[cfg(any(target_os = "linux", test))]
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Whose folders count as sealed, and where. A launch always uses the default; tests name a
/// folder of their own, because they cannot make a file that belongs to root.
#[derive(Clone)]
pub(super) struct Trust {
    pub(super) owner: u32,
    /// The folders below which a folder can be granted whole.
    pub(super) roots: Vec<PathBuf>,
    /// Every folder from a walk's root up to this one must be sealed too.
    pub(super) top: PathBuf,
}

impl Default for Trust {
    fn default() -> Self {
        Self {
            owner: 0,
            roots: super::system_links::sealed_roots(),
            top: PathBuf::from("/"),
        }
    }
}

impl Trust {
    /// Whether only the trusted owner can change what has this owner and mode. An access list
    /// that lets a named user write shows in the group bits.
    fn sealed(&self, owner: u32, mode: u32) -> bool {
        owner == self.owner && mode & 0o022 == 0
    }

    /// Whether `path` is in a folder that can be granted whole, and every user may list it.
    fn covers(&self, path: &Path, mode: u32) -> bool {
        mode & 0o004 != 0 && self.roots.iter().any(|root| path.starts_with(root))
    }

    /// Whether the folders above `root` are sealed, so nobody else can put another folder there.
    fn above(&self, root: &Path) -> bool {
        root.starts_with(&self.top)
            && root
                .ancestors()
                .skip(1)
                .take_while(|path| path.starts_with(&self.top))
                .all(|path| {
                    std::fs::symlink_metadata(path)
                        .is_ok_and(|m| m.is_dir() && self.sealed(m.uid(), m.mode()))
                })
    }
}

/// What the walks of one launch share.
#[derive(Default)]
pub(super) struct Shared {
    /// The package files this launch has verified.
    pub(super) packages: VenvRecords,
    /// The largest folders that one rule can grant, from every finished walk.
    pub(super) folders: Vec<Grant>,
    pub(super) trust: Trust,
}

/// What the walk has proven about one folder it is in.
pub(super) struct Tally {
    device: u64,
    inode: u64,
    /// Only root can change this folder and every folder above it.
    sealed: bool,
    /// One rule may grant it: it is one of the system folders or inside one.
    covered: bool,
    /// Entries that are not proven yet. It starts at all of them, so an entry the walk leaves
    /// out for any reason keeps the folder from being granted whole.
    unproven: usize,
    /// How many files and folders were granted when the walk entered this folder.
    grants: usize,
    folders: usize,
}

impl Tally {
    /// `parent` is the folder the walk came from, or `None` for the root of the walk.
    pub(super) fn new(
        trust: &Trust,
        path: &Path,
        metadata: &std::fs::Metadata,
        parent: Option<&Tally>,
        entries: usize,
        (grants, folders): (usize, usize),
    ) -> Self {
        // Another file system below a sealed folder reports the owners it likes.
        let above = match parent {
            Some(parent) => parent.sealed && parent.device == metadata.dev(),
            None => trust.above(path),
        };
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            sealed: above && metadata.is_dir() && trust.sealed(metadata.uid(), metadata.mode()),
            covered: trust.covers(path, metadata.mode()),
            unproven: entries,
            grants,
            folders,
        }
    }

    /// One entry is proven: a folder that closed so, or a link. A link gives nothing by itself,
    /// because the rule that holds for its target decides.
    pub(super) fn proven(&mut self) {
        self.unproven -= 1;
    }

    /// A regular file the walk granted without asking a package record.
    pub(super) fn file(&mut self, trust: &Trust, owner: u32, mode: u32) {
        if trust.sealed(owner, mode) {
            self.unproven -= 1;
        }
    }

    /// The walk has left this folder. Records it when one rule can grant it, in place of the
    /// folders below it, and says whether everything in it is proven.
    pub(super) fn close(self, path: PathBuf, grants: usize, folders: &mut Vec<Grant>) -> bool {
        if !self.sealed || !self.covered || self.unproven != 0 {
            return false;
        }
        if grants > self.grants {
            folders.truncate(self.folders);
            folders.push((path, self.device, self.inode));
        }
        true
    }
}

/// The files that still need a rule of their own: those outside every one of `folders`, and
/// those in `kept`, whose identity a later step replaces.
#[cfg(any(target_os = "linux", test))]
pub(super) fn remaining(
    files: BTreeMap<PathBuf, (u64, u64)>,
    folders: &BTreeMap<PathBuf, (u64, u64)>,
    kept: &BTreeSet<PathBuf>,
) -> BTreeMap<PathBuf, (u64, u64)> {
    // Both are in path order and no folder is inside another, so the last folder that sorts before
    // a file is the only one that can hold it.
    let mut folders = folders.keys().peekable();
    let mut last: Option<&PathBuf> = None;
    files
        .into_iter()
        .filter(|(path, _)| {
            while let Some(folder) = folders.next_if(|folder| *folder <= path) {
                last = Some(folder);
            }
            kept.contains(path) || !last.is_some_and(|folder| path.starts_with(folder))
        })
        .collect()
}

#[cfg(test)]
#[path = "sealed_folders_tests.rs"]
mod tests;
