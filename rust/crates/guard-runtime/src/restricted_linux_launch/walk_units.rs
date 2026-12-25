//! Walks the subtrees of one system folder side by side.
//!
//! Most of a cold walk waits for the disk, and one system folder can hold most of the files. Each
//! subtree is walked here as it would be in line, with the same checks, and the walk of the folder
//! then takes the result over in its own order. It takes over only a subtree that is complete, is
//! still the same folder and fits both limits. Any other one it walks itself, so what is refused or
//! left out, and for which reason, is decided in one place.
use super::paths::{child, protected, run, Bounds, Found, Frame};
use super::sealed_folders::Tally;
use nix::fcntl::AtFlags;
use nix::sys::stat::fstatat;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const WALKERS: usize = 8;

/// A walked subtree and the identity of its folder.
pub(super) type Unit = ((u64, u64), Found);

/// What `one` learned about a subtree.
enum Seen {
    Walked(Unit),
    /// This folder holds more entries than one subtree may.
    Oversize((u64, u64)),
}

/// The subtrees of a folder that need no second look, by name.
#[derive(Default)]
pub(super) struct Ahead {
    pub(super) units: HashMap<CString, Unit>,
    pub(super) oversize: HashMap<CString, (u64, u64)>,
    /// How many names the threads asked for.
    #[cfg(test)]
    asked: usize,
}
impl Ahead {
    /// Whether the subtree `name`, still the folder `identity`, was counted as too large. The walk
    /// drops it then, which grants less, so it is not counted a second time.
    pub(super) fn too_large(&self, name: &CStr, identity: (u64, u64)) -> bool {
        self.oversize.get(name) == Some(&identity)
    }
}

/// Every subtree of `folder` that could be walked or counted.
pub(super) fn ahead(folder: &Frame, bounds: &Bounds) -> Ahead {
    let names = folder.names.as_slice();
    let next = AtomicUsize::new(0);
    let work = || {
        let mut found = Vec::new();
        while let Some(name) = names.get(next.fetch_add(1, Ordering::Relaxed)) {
            // Out of time: the walk of the folder says so at its next entry.
            if Instant::now() >= bounds.deadline {
                break;
            }
            if let Some(unit) = one(folder, name, bounds) {
                found.push((name.clone(), unit));
            }
        }
        found
    };
    std::thread::scope(|scope| {
        // This thread walks too, so a thread that cannot start only costs time.
        let helpers: Vec<_> = (1..names.len().min(WALKERS))
            .filter_map(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok())
            .collect();
        let mut found = work();
        for helper in helpers {
            // The walk of the folder does what a failed helper has not done.
            found.extend(helper.join().unwrap_or_default());
        }
        let mut ahead = Ahead {
            #[cfg(test)]
            asked: next.load(Ordering::Relaxed),
            ..Ahead::default()
        };
        for (name, seen) in found {
            match seen {
                Seen::Walked(unit) => drop(ahead.units.insert(name, unit)),
                Seen::Oversize(identity) => drop(ahead.oversize.insert(name, identity)),
            }
        }
        ahead
    })
}

/// The subtree `name` of `folder`, or `None` when the walk of the folder has to decide.
#[allow(clippy::unnecessary_cast)]
fn one(folder: &Frame, name: &CStr, bounds: &Bounds) -> Option<Seen> {
    let metadata = fstatat(&folder.file, name, AtFlags::AT_SYMLINK_NOFOLLOW).ok()?;
    let text = name.to_str().ok()?;
    let path = folder
        .path
        .join(std::ffi::OsStr::from_bytes(name.to_bytes()));
    if metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
        || protected(&path, text, bounds.secrets).unwrap_or(true)
    {
        return None;
    }
    let identity = (metadata.st_dev as u64, metadata.st_ino as u64);
    let file = child(&folder.file, name, identity.0, identity.1).ok()?;
    let limit = bounds.unit_limit;
    let skipped =
        |path: &std::path::Path, name: &str| protected(path, name, bounds.secrets).unwrap_or(true);
    if super::subtree_size::exceeds_shared(&file, &path, limit, bounds.deadline, skipped).ok()? {
        return Some(Seen::Oversize(identity));
    }
    let bounds = Bounds {
        limit,
        lenient_depth: 0,
        ..*bounds
    };
    let tally = |path: &std::path::Path, metadata: &std::fs::Metadata, names| {
        Tally::new(
            bounds.trust,
            path,
            metadata,
            Some(&folder.tally),
            names,
            (0, 0),
        )
    };
    let first = Frame::new(path, file, limit, bounds.deadline, tally).ok()?;
    Some(Seen::Walked((identity, run(first, &bounds).ok()?)))
}

#[cfg(test)]
#[path = "walk_units_tests.rs"]
mod tests;
