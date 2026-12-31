//! Keeping many files or directories by several threads at once.
//!
//! Each clone is one call that waits for the file system. A workspace with a
//! cache beside its sources has thousands of files to clone one at a time,
//! and one thread alone could spend the whole time budget on them.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use crate::at;
use crate::capture::{clone_open_file, leaf_of, open_source, Deadline};
use crate::record::components;
use crate::{trees, unavailable, JournalError, Result};

/// More than this many gained nothing when measured.
const THREADS: usize = 4;
/// Fewer items than this per thread are not worth a thread.
const LEAST: usize = 16;

/// Runs `work` on consecutive parts of `items`, each on its own thread, and
/// returns the results in the order of `items`.
pub(crate) fn share<T: Sync, R: Send>(
    items: &[T],
    least: usize,
    work: impl Fn(&[T]) -> Result<Vec<R>> + Sync,
) -> Result<Vec<R>> {
    let threads = THREADS.min(items.len() / least.max(1));
    if threads < 2 {
        return work(items);
    }
    let work = &work;
    let parts: Vec<Result<Vec<R>>> = std::thread::scope(|scope| {
        let running: Vec<_> = items
            .chunks(items.len().div_ceil(threads))
            .map(|part| {
                let spawned = std::thread::Builder::new()
                    .name("undo-journal-keep".to_owned())
                    .spawn_scoped(scope, move || work(part));
                (part, spawned)
            })
            .collect();
        running
            .into_iter()
            .map(|(part, spawned)| match spawned {
                Ok(thread) => thread
                    .join()
                    .unwrap_or(Err(JournalError::Unavailable("cannot keep a changed file"))),
                Err(_) => work(part),
            })
            .collect()
    });
    let mut all = Vec::with_capacity(items.len());
    for part in parts {
        all.extend(part?);
    }
    Ok(all)
}

/// A file to clone, and where to.
pub(crate) struct Wanted<'a> {
    pub(crate) path: &'a [u8],
    pub(crate) target: PathBuf,
}

/// What became of one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Cloned {
    /// Its size when it was cloned.
    Kept(u64),
    /// It is no longer there.
    Gone,
    /// It has to be copied instead.
    Not,
}

pub(crate) fn clone_files(
    root: BorrowedFd<'_>,
    files: &[Wanted<'_>],
    deadline: Deadline,
) -> Result<Vec<Cloned>> {
    share(files, LEAST, |part| {
        let mut parent = None;
        let mut done = Vec::with_capacity(part.len());
        for file in part {
            deadline.check()?;
            let dir = open_parent_cached(&mut parent, root, file.path)?;
            done.push(match open_source(dir, leaf_of(file.path))? {
                None => Cloned::Gone,
                Some((source, len)) if clone_open_file(&source, &file.target) => Cloned::Kept(len),
                Some(_) => Cloned::Not,
            });
        }
        Ok(done)
    })
}

/// A directory to clone whole: its path, the inode the walk saw, and where
/// to.
pub(crate) struct WantedTree<'a> {
    pub(crate) path: &'a [u8],
    pub(crate) ino: u64,
    pub(crate) target: PathBuf,
}

/// Whether each directory was cloned. One that was not leaves nothing.
pub(crate) fn clone_trees(
    root: BorrowedFd<'_>,
    dirs: &[WantedTree<'_>],
    deadline: Deadline,
) -> Result<Vec<bool>> {
    share(dirs, 1, |part| {
        let mut done = Vec::with_capacity(part.len());
        for dir in part {
            deadline.check()?;
            let cloned = trees::open_same_dir(root, dir.path, dir.ino)
                .is_some_and(|fd| trees::clone_tree(fd.as_fd(), &dir.target));
            if !cloned {
                let _ = std::fs::remove_dir_all(&dir.target);
            }
            done.push(cloned);
        }
        Ok(done)
    })
}

/// The directory holding `path`, reopened from the root without following
/// a link. Files of one directory come together in walk order, so the last
/// one opened is kept.
pub(crate) fn open_parent_cached<'p>(
    cache: &'p mut Option<(Vec<u8>, OwnedFd)>,
    root: BorrowedFd<'_>,
    path: &[u8],
) -> Result<BorrowedFd<'p>> {
    let up = match path.iter().rposition(|byte| *byte == b'/') {
        Some(cut) => &path[..cut],
        None => &path[..0],
    };
    if cache.as_ref().is_none_or(|(dir, _)| dir != up) {
        let parts =
            components(path).ok_or(JournalError::Unavailable("a walked path is not relative"))?;
        let fd = at::open_parent(root, &parts)
            .map_err(unavailable("cannot read a writable root"))?
            .ok_or(JournalError::Unavailable("a walked directory is gone"))?;
        *cache = Some((up.to_vec(), fd));
    }
    cache
        .as_ref()
        .map(|(_, fd)| fd.as_fd())
        .ok_or(JournalError::Unavailable("a walked directory is gone"))
}

#[cfg(test)]
#[path = "sharing_tests.rs"]
mod tests;
