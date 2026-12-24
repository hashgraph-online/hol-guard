//! Counts a system subtree before the walk reads the identity of its files.
use super::BoundaryResult as Result;
use nix::dir::{Dir, Type};
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

/// How many threads count one large subtree, and how many folders are worth them.
const COUNTERS: usize = 4;
const MINIMUM_FOLDERS: usize = 32;

#[cfg(test)]
thread_local! {
    /// The subtrees this thread counted alone, so a test can tell a second count from none.
    pub(super) static COUNTED: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// What one folder says about the subtree.
enum Seen {
    /// The folders in it, relative to the subtree, which are still to be counted.
    Folders(Vec<PathBuf>),
    TooMany,
    /// It cannot be counted.
    Unknown,
}

/// Counts the entries of the folder `below`.
fn folder_entries(
    root: &File,
    (folder, below): (&Path, &Path),
    limit: usize,
    deadline: Instant,
    seen: &AtomicUsize,
    skipped: &impl Fn(&Path, &str) -> bool,
) -> Result<Seen> {
    super::index_snapshot::check(deadline)?;
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let Ok(mut directory) = Dir::openat(root, below, flags, Mode::empty()) else {
        return Ok(Seen::Unknown);
    };
    let mut pending = Vec::new();
    for entry in directory.iter() {
        super::index_snapshot::check(deadline)?;
        let Ok(entry) = entry else {
            return Ok(Seen::Unknown);
        };
        let name = entry.file_name();
        if name.to_bytes() == b"." || name.to_bytes() == b".." {
            continue;
        }
        if seen.fetch_add(1, Ordering::Relaxed) >= limit {
            return Ok(Seen::TooMany);
        }
        match entry.file_type() {
            Some(Type::Directory) => {}
            Some(_) => continue,
            None => return Ok(Seen::Unknown),
        }
        let path = below.join(OsStr::from_bytes(name.to_bytes()));
        // The walk leaves out a folder whose name it cannot represent.
        if name
            .to_str()
            .is_ok_and(|text| !skipped(&folder.join(&path), text))
        {
            pending.push(path);
        }
    }
    Ok(Seen::Folders(pending))
}

/// Whether the walk would visit more than `limit` entries below `folder`, which
/// is open as `root`. `skipped` names the folders the walk does not enter.
///
/// This only decides that a subtree is dropped, which grants less. Anything it
/// cannot read answers `false`, and the walk then meets the same folder with its
/// own checks and its own limit.
pub(super) fn exceeds(
    root: &File,
    folder: &Path,
    limit: usize,
    deadline: Instant,
    skipped: impl Fn(&Path, &str) -> bool,
) -> Result<bool> {
    #[cfg(test)]
    COUNTED.with_borrow_mut(|counted| counted.push(folder.to_path_buf()));
    let mut pending = vec![PathBuf::from(".")];
    let seen = AtomicUsize::new(0);
    while let Some(below) = pending.pop() {
        match folder_entries(root, (folder, &below), limit, deadline, &seen, &skipped)? {
            Seen::Folders(more) => pending.extend(more),
            Seen::TooMany => return Ok(true),
            Seen::Unknown => return Ok(false),
        }
    }
    super::index_snapshot::check(deadline)?;
    Ok(false)
}

/// The same answer from several threads, one level of folders after the other. On a cold disk
/// nearly all the time of a walk goes into reading its folders for the first time.
pub(super) fn exceeds_shared(
    root: &File,
    folder: &Path,
    limit: usize,
    deadline: Instant,
    skipped: impl Fn(&Path, &str) -> bool + Sync,
) -> Result<bool> {
    let mut pending = vec![PathBuf::from(".")];
    let seen = AtomicUsize::new(0);
    while !pending.is_empty() {
        let next = AtomicUsize::new(0);
        let count = || {
            let mut found = Vec::new();
            while let Some(below) = pending.get(next.fetch_add(1, Ordering::Relaxed)) {
                let one = folder_entries(root, (folder, below), limit, deadline, &seen, &skipped);
                let last = !matches!(one, Ok(Seen::Folders(_)));
                found.push(one);
                if last {
                    next.store(pending.len(), Ordering::Relaxed);
                }
            }
            found
        };
        let helpers = if pending.len() < MINIMUM_FOLDERS {
            1
        } else {
            COUNTERS
        };
        let found = std::thread::scope(|scope| {
            // This thread counts too, so a thread that cannot start only costs time.
            let helpers: Vec<_> = (1..helpers)
                .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, count).ok())
                .collect();
            let mut found = count();
            for helper in helpers {
                found.extend(helper.join().unwrap_or_else(|_| vec![Ok(Seen::Unknown)]));
            }
            found
        });
        let mut level = Vec::new();
        let mut unknown = false;
        for one in found {
            match one? {
                Seen::Folders(more) => level.extend(more),
                Seen::TooMany => return Ok(true),
                Seen::Unknown => unknown = true,
            }
        }
        if unknown {
            return Ok(false);
        }
        pending = level;
    }
    super::index_snapshot::check(deadline)?;
    Ok(false)
}

#[cfg(test)]
#[path = "subtree_size_tests.rs"]
mod tests;
