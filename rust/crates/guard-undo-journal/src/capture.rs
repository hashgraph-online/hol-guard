//! Keeping the current state of named paths.
//!
//! The Linux box names the paths its overlay changed and keeps them here
//! before the overlay reaches the workspace. Restore keeps the paths it is
//! about to replace the same way, so a restore can be undone.

use std::collections::HashSet;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use nix::dir::Dir;

use crate::at::{self, Kind};
use crate::catalog::Catalog;
use crate::record::{components, Prior};
use crate::store::CallWriter;
use crate::{unavailable, Budget, JournalError, Limit, Result};

/// How much of a named path to keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    /// The path itself. A directory keeps its mode, not its entries.
    Entry,
    /// The path and, for a directory, everything under it. For a path the
    /// change deletes or replaces, and for a directory whose old entries the
    /// change hides (an opaque overlay directory).
    Tree,
}

/// A named path, relative to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    pub path: Vec<u8>,
    pub depth: Depth,
}

/// Keeps the current state of each named path under the writer's root.
/// Paths inside a rebuildable directory are skipped. A path under an
/// ancestor that is not a directory is skipped too: that ancestor's own
/// record restores it.
pub fn keep_named(writer: &mut CallWriter, named: &[Named], budget: Budget) -> Result<()> {
    keep_each(writer, named, budget, false, true)
}

/// [`keep_named`] for Git metadata: nothing under it is a rebuildable
/// cache, even where a name matches one, so no path is skipped for its name.
pub fn keep_metadata(writer: &mut CallWriter, named: &[Named], budget: Budget) -> Result<()> {
    writer.mark_metadata();
    keep_each(writer, named, budget, false, false)
}

/// Keeps every path a restore is about to overwrite or remove, even one
/// under a rebuildable directory: the restore writes it, so its undo record
/// must hold it. Rebuildable directories found below a named tree are still
/// left out, as everywhere, except in Git metadata, which holds none. A
/// backup over budget fails before the restore writes anything.
pub(crate) fn keep_for_restore(
    writer: &mut CallWriter,
    named: &[Named],
    budget: Budget,
    metadata: bool,
) -> Result<()> {
    if metadata {
        writer.mark_metadata();
    }
    keep_each(writer, named, budget, true, !metadata)
}

fn keep_each(
    writer: &mut CallWriter,
    named: &[Named],
    budget: Budget,
    every_named: bool,
    exclusions: bool,
) -> Result<()> {
    let root = writer.root().to_path_buf();
    let root_fd = at::open_root(&root).map_err(unavailable("cannot open a writable root"))?;
    let mut capture = Capture::new(writer, &root, budget)?;
    capture.exclusions = exclusions;
    let mut seen = HashSet::new();
    for item in named {
        let parts = components(&item.path)
            .ok_or(JournalError::Unavailable("a named path is not relative"))?;
        if !seen.insert(item.path.clone()) || (!every_named && capture.rebuildable_ancestor(&parts))
        {
            continue;
        }
        let Some(parent) = at::open_parent(root_fd.as_fd(), &parts)
            .map_err(unavailable("cannot read a writable root"))?
        else {
            continue;
        };
        capture.keep(parent.as_fd(), &item.path, item.depth, &mut seen)?;
    }
    Ok(())
}

/// When a capture's time is over.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Deadline {
    started: Instant,
    time: std::time::Duration,
}

impl Deadline {
    pub(crate) fn check(self) -> Result<()> {
        if self.started.elapsed() > self.time {
            return Err(JournalError::OverBudget(Limit::Time));
        }
        Ok(())
    }
}

/// One capture's progress against its budget.
pub(crate) struct Capture<'a> {
    pub(crate) writer: &'a mut CallWriter,
    root: PathBuf,
    budget: Budget,
    started: Instant,
    entries: usize,
    bytes: u64,
    clones: bool,
    /// Whether rebuildable directories are left out.
    exclusions: bool,
}

impl<'a> Capture<'a> {
    pub(crate) fn new(
        writer: &'a mut CallWriter,
        root: &Path,
        budget: Budget,
    ) -> Result<Capture<'a>> {
        let clones = clones_between(root, writer.blobs_dir());
        Ok(Capture {
            writer,
            root: root.to_path_buf(),
            budget,
            started: Instant::now(),
            entries: 0,
            bytes: 0,
            clones,
            exclusions: true,
        })
    }

    pub(crate) fn tick(&mut self) -> Result<()> {
        self.entries += 1;
        if self.entries > self.budget.entries {
            return Err(JournalError::OverBudget(Limit::Entries));
        }
        self.check_time()
    }

    pub(crate) fn check_time(&self) -> Result<()> {
        self.deadline().check()
    }

    pub(crate) fn deadline(&self) -> Deadline {
        Deadline {
            started: self.started,
            time: self.budget.time,
        }
    }

    /// Whether files can be cloned into the journal, not copied.
    pub(crate) fn clones(&self) -> bool {
        self.clones
    }

    pub(crate) fn rebuildable_ancestor(&self, parts: &[&[u8]]) -> bool {
        if !self.exclusions {
            return false;
        }
        let mut parent = self.root.clone();
        for part in &parts[..parts.len().saturating_sub(1)] {
            if Catalog::shipped().rebuildable(&parent, at::name(part)) {
                return true;
            }
            parent.push(at::name(part));
        }
        false
    }

    fn rebuildable_dir(&self, path: &[u8]) -> bool {
        if !self.exclusions {
            return false;
        }
        let full = self.root.join(at::name(path));
        match (full.parent(), full.file_name()) {
            (Some(parent), Some(leaf)) => Catalog::shipped().rebuildable(parent, leaf),
            _ => false,
        }
    }

    /// Keeps the path `path`, whose last component lives in `dir`.
    fn keep(
        &mut self,
        dir: BorrowedFd<'_>,
        path: &[u8],
        depth: Depth,
        seen: &mut HashSet<Vec<u8>>,
    ) -> Result<()> {
        self.tick()?;
        let leaf = leaf_of(path);
        let Some(stat) = at::stat(dir, leaf).map_err(unavailable("cannot read a writable root"))?
        else {
            self.writer.keep(path, Prior::Absent);
            return Ok(());
        };
        match at::kind(&stat) {
            Kind::File => {
                let place = self.writer.new_blob();
                let prior = self.keep_file(dir, path, at::mode(&stat), place)?;
                self.writer.keep(path, prior.unwrap_or(Prior::Absent));
            }
            Kind::Link => {
                let target = at::read_link(dir, leaf).map_err(unavailable("cannot read a link"))?;
                self.writer.keep(
                    path,
                    Prior::Link {
                        target: crate::record::encode(&target),
                    },
                );
            }
            Kind::Dir => {
                self.writer.keep(
                    path,
                    Prior::Dir {
                        mode: at::mode(&stat),
                    },
                );
                if depth == Depth::Tree && !self.rebuildable_dir(path) {
                    let child = at::open_dir(dir, leaf)
                        .map_err(unavailable("cannot read a writable root"))?;
                    self.keep_children(child, path, seen)?;
                }
            }
            Kind::Other => {
                return Err(JournalError::Unavailable(
                    "a changed path is not a file, link or directory",
                ))
            }
        }
        Ok(())
    }

    fn keep_children(
        &mut self,
        dir: OwnedFd,
        path: &[u8],
        seen: &mut HashSet<Vec<u8>>,
    ) -> Result<()> {
        let names = list(&dir)?;
        for name in names {
            let mut child = path.to_vec();
            child.push(b'/');
            child.extend_from_slice(&name);
            if seen.insert(child.clone()) {
                self.keep(dir.as_fd(), &child, Depth::Tree, seen)?;
            }
        }
        Ok(())
    }

    /// Copies a regular file into the blob given, by name and path. Clones where the volume allows;
    /// a clone costs no bytes against the budget. `None` when the file is no
    /// longer there.
    pub(crate) fn keep_file(
        &mut self,
        dir: BorrowedFd<'_>,
        path: &[u8],
        mode: u32,
        (blob, target): (String, PathBuf),
    ) -> Result<Option<Prior>> {
        let Some((mut source, len)) = open_source(dir, leaf_of(path))? else {
            return Ok(None);
        };
        let cloned = self.clones && clone_open_file(&source, &target);
        if !cloned {
            self.bytes = self.bytes.saturating_add(len);
            if self.bytes > self.budget.bytes {
                return Err(JournalError::OverBudget(Limit::Bytes));
            }
            let mut out = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&target)
                .map_err(unavailable("cannot write a blob"))?;
            io::copy(&mut source, &mut out).map_err(unavailable("cannot write a blob"))?;
        }
        Ok(Some(Prior::File { mode, len, blob }))
    }
}

/// The regular file `leaf` of `dir`, open, and its size. `None` when it is
/// no longer there.
pub(crate) fn open_source(dir: BorrowedFd<'_>, leaf: &[u8]) -> Result<Option<(File, u64)>> {
    let source = match at::open_file(dir, leaf) {
        Ok(source) => source,
        Err(nix::errno::Errno::ENOENT) => return Ok(None),
        Err(error) => return Err(unavailable("cannot read a changed file")(error)),
    };
    let meta = source
        .metadata()
        .map_err(unavailable("cannot read a changed file"))?;
    if !meta.is_file() {
        return Err(JournalError::Unavailable(
            "a changed file is not a regular file",
        ));
    }
    Ok(Some((source, meta.len())))
}

/// Clones the file the capture opened and checked to `target`. The clone
/// reads that open file, never a path that could since name another, and
/// only a real clone shares storage: a volume that cannot clone it fails the
/// call, so its bytes go through the bounded copy instead. `false` leaves
/// `target` absent.
#[cfg(target_os = "macos")]
pub(crate) fn clone_open_file(source: &File, target: &Path) -> bool {
    rustix::fs::fclonefileat(
        source,
        rustix::fs::CWD,
        target,
        rustix::fs::CloneFlags::empty(),
    )
    .is_ok()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn clone_open_file(_source: &File, _target: &Path) -> bool {
    false
}

/// Whether a copy from `root` into the journal shares storage: same volume,
/// and a volume that clones (APFS).
#[cfg(target_os = "macos")]
pub(crate) fn clones_between(root: &Path, journal: &Path) -> bool {
    let same = match (std::fs::metadata(root), std::fs::metadata(journal)) {
        (Ok(a), Ok(b)) => {
            use std::os::unix::fs::MetadataExt;
            a.dev() == b.dev()
        }
        _ => false,
    };
    same && nix::sys::statfs::statfs(root).is_ok_and(|stat| stat.filesystem_type_name() == "apfs")
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn clones_between(_root: &Path, _journal: &Path) -> bool {
    false
}

pub(crate) fn leaf_of(path: &[u8]) -> &[u8] {
    path.rsplit(|byte| *byte == b'/').next().unwrap_or(path)
}

pub(crate) fn list(dir: &OwnedFd) -> Result<Vec<Vec<u8>>> {
    list_within(dir, None)
}

/// [`list`], given up once `deadline` is over.
pub(crate) fn list_within(dir: &OwnedFd, deadline: Option<Deadline>) -> Result<Vec<Vec<u8>>> {
    let dup = nix::unistd::dup(dir.as_fd()).map_err(unavailable("cannot read a directory"))?;
    let mut listing = Dir::from_fd(dup).map_err(unavailable("cannot read a directory"))?;
    let mut names = Vec::new();
    for entry in listing.iter() {
        if let Some(deadline) = deadline {
            deadline.check()?;
        }
        let entry = entry.map_err(unavailable("cannot read a directory"))?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            names.push(name.to_vec());
        }
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
#[path = "capture_tests.rs"]
mod tests;
