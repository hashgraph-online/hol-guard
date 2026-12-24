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

const WALKERS: usize = 8;

/// A walked subtree and the identity of its folder.
pub(super) type Unit = ((u64, u64), Found);

/// Every subtree of `folder` that could be walked, by name.
pub(super) fn ahead(folder: &Frame, bounds: &Bounds) -> HashMap<CString, Unit> {
    let names = folder.names.as_slice();
    let next = AtomicUsize::new(0);
    let work = || {
        let mut found = Vec::new();
        while let Some(name) = names.get(next.fetch_add(1, Ordering::Relaxed)) {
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
        let mut found: HashMap<_, _> = work().into_iter().collect();
        for helper in helpers {
            // The walk of the folder does what a failed helper has not done.
            found.extend(helper.join().unwrap_or_default());
        }
        found
    })
}

/// The subtree `name` of `folder`, or `None` when the walk of the folder has to decide.
#[allow(clippy::unnecessary_cast)]
fn one(folder: &Frame, name: &CStr, bounds: &Bounds) -> Option<Unit> {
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
        return None;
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
    Some((identity, run(first, &bounds).ok()?))
}

#[cfg(test)]
#[path = "walk_units_tests.rs"]
mod tests;
