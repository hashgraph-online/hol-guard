//! Which checkouts a folder that a command removes holds.
//!
//! The whole folder is read: `node_modules`, `target` and `.venv` go deeper
//! than any small limit and are removed every day, so a search that stopped
//! early would either ask about all of them or miss a checkout. Only names are
//! read, and several threads share the work. A search that could not finish
//! says so and is never taken for a complete one.

use super::index_parent_is_directory;
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How deep the search goes, and how many entries it reads.
const DEPTH: usize = 64;
const ENTRIES: usize = 1_000_000;
/// How many checkouts are asked. A removal that takes more keeps its review.
pub(super) const CHECKOUTS: usize = 12;
/// How long the searches of one hook call may take together.
const TIME: Duration = Duration::from_millis(if cfg!(test) { 60_000 } else { 1_500 });
/// How many threads read, and how many folders are worth another one.
const READERS: usize = 8;
const FOLDERS_EACH: usize = 16;

/// Why a search did not see the whole folder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Incomplete {
    Metadata,
    ReadDirectory,
    DepthLimit,
    EntryLimit,
    CheckoutLimit,
    TimeLimit,
}

type Found = Result<Vec<PathBuf>, Incomplete>;

thread_local! {
    /// What the open hook call has searched. None outside a call.
    static SEARCHED: RefCell<Option<Vec<(PathBuf, Found)>>> = const { RefCell::new(None) };
    /// How long those searches took.
    static SPENT: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

/// Keep what is searched until `call_ended`: one hook call reads its command
/// several times.
pub(in crate::pretool) fn call_began() {
    SPENT.with(|spent| spent.set(Duration::ZERO));
    SEARCHED.with(|searched| *searched.borrow_mut() = Some(Vec::new()));
}

pub(in crate::pretool) fn call_ended() {
    SEARCHED.with(|searched| *searched.borrow_mut() = None);
}

pub(super) fn checked_marker(folder: &Path) -> Result<bool, Incomplete> {
    match folder.join(".git").symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Incomplete::Metadata),
    }
}

/// The checkouts at and below `folder`, also one inside another, without
/// following a link: a removal takes the link alone.
pub(super) fn below(folder: &Path) -> Found {
    let known = SEARCHED.with(|searched| {
        let searched = searched.borrow();
        let known = searched.as_ref()?.iter().find(|(path, _)| path == folder);
        known.map(|(_, found)| found.clone())
    });
    if let Some(found) = known {
        return found;
    }
    let in_a_call = SEARCHED.with(|searched| searched.borrow().is_some());
    let spent = if in_a_call {
        SPENT.with(Cell::get)
    } else {
        Duration::ZERO
    };
    let began = Instant::now();
    let until = began + TIME.saturating_sub(spent);
    let found = search(folder, DEPTH, ENTRIES, CHECKOUTS, until);
    SPENT.with(|total| total.set(spent + began.elapsed()));
    SEARCHED.with(|searched| {
        if let Some(searched) = searched.borrow_mut().as_mut() {
            searched.push((folder.to_path_buf(), found.clone()));
        }
    });
    found
}

#[cfg(test)]
pub(super) fn below_with_limits(
    folder: &Path,
    depth: usize,
    entries: usize,
    checkouts: usize,
) -> Found {
    search(folder, depth, entries, checkouts, Instant::now() + TIME)
}

pub(super) fn search(
    folder: &Path,
    depth_limit: usize,
    entries: usize,
    checkouts: usize,
    until: Instant,
) -> Found {
    let metadata = folder
        .symlink_metadata()
        .map_err(|_| Incomplete::Metadata)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(Vec::new());
    }
    if !index_parent_is_directory(&metadata) {
        return Err(Incomplete::Metadata);
    }
    let read = AtomicUsize::new(0);
    let bounds = Bounds {
        read: &read,
        entries,
        until,
    };
    let mut found = Vec::new();
    let mut level = vec![folder.to_path_buf()];
    // The folders at the limit are still read: with no folder in them the
    // search is complete.
    for _ in 0..=depth_limit {
        let seen = read_level(&level, bounds)?;
        found.extend(seen.checkouts);
        if found.len() > checkouts {
            return Err(Incomplete::CheckoutLimit);
        }
        if seen.folders.is_empty() {
            return Ok(found);
        }
        level = seen.folders;
    }
    Err(Incomplete::DepthLimit)
}

#[derive(Clone, Copy)]
struct Bounds<'a> {
    read: &'a AtomicUsize,
    entries: usize,
    until: Instant,
}

#[derive(Default)]
struct Seen {
    checkouts: Vec<PathBuf>,
    folders: Vec<PathBuf>,
}

fn read_level(level: &[PathBuf], bounds: Bounds<'_>) -> Result<Seen, Incomplete> {
    let readers = level.len().div_ceil(FOLDERS_EACH).min(READERS);
    if readers < 2 {
        return read_folders(level, bounds);
    }
    let mut all = Seen::default();
    std::thread::scope(|scope| {
        let readers: Vec<_> = level
            .chunks(level.len().div_ceil(readers))
            .map(|part| scope.spawn(move || read_folders(part, bounds)))
            .collect();
        for reader in readers {
            let seen = reader.join().map_err(|_| Incomplete::ReadDirectory)??;
            all.checkouts.extend(seen.checkouts);
            all.folders.extend(seen.folders);
        }
        Ok(all)
    })
}

fn read_folders(folders: &[PathBuf], bounds: Bounds<'_>) -> Result<Seen, Incomplete> {
    let mut seen = Seen::default();
    for folder in folders {
        if Instant::now() >= bounds.until {
            return Err(Incomplete::TimeLimit);
        }
        let mut checkout = false;
        for entry in std::fs::read_dir(folder).map_err(|_| Incomplete::ReadDirectory)? {
            let entry = entry.map_err(|_| Incomplete::ReadDirectory)?;
            let read = bounds.read.fetch_add(1, Ordering::Relaxed);
            if read >= bounds.entries {
                return Err(Incomplete::EntryLimit);
            }
            if read % 1_024 == 1_023 && Instant::now() >= bounds.until {
                return Err(Incomplete::TimeLimit);
            }
            let name = entry.file_name();
            if name == ".git" || (name.eq_ignore_ascii_case(".git") && checked_marker(folder)?) {
                checkout = true;
                continue;
            }
            let kind = entry.file_type().map_err(|_| Incomplete::Metadata)?;
            if kind.is_symlink() || !kind.is_dir() {
                continue;
            }
            let child = entry.path();
            let metadata = child.symlink_metadata().map_err(|_| Incomplete::Metadata)?;
            if !index_parent_is_directory(&metadata) {
                return Err(Incomplete::Metadata);
            }
            seen.folders.push(child);
        }
        if checkout {
            seen.checkouts.push(folder.clone());
        }
    }
    Ok(seen)
}
