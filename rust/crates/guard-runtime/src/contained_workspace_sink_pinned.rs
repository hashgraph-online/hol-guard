//! Private copies of the paths granted outside the workspace. Bubblewrap
//! resolves a bind source by name when the box starts, so a path swapped for
//! a link after it was checked would bring its new target in. Each grant is
//! opened without following a link, compared with what the plan pinned, and
//! read through that descriptor into a directory only this run holds.

use std::collections::BTreeMap;
use std::fs::{DirBuilder, File, Metadata, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::super::plan_check::{identity_of, Pinned};

/// Entries one run may copy, and how deep.
const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 16;

/// What is left of the run's copy allowance.
struct Budget {
    entries: usize,
    bytes: u64,
}

/// Copy every pinned path below `into`, giving the copy to bind at each. `None`
/// when one is not what was pinned or does not fit, so the run must not start.
pub(super) fn copies(pinned: &[Pinned], into: &Path) -> Option<BTreeMap<String, String>> {
    let mut found = BTreeMap::new();
    if pinned.is_empty() {
        return Some(found);
    }
    let mut budget = Budget {
        entries: MAX_ENTRIES,
        bytes: guard_command::contained_box_fit::MAX_PINNED_BYTES,
    };
    make_directory(into)?;
    for (number, read) in pinned.iter().enumerate() {
        let (path, identity) = read.parts();
        let opened = open(path)?;
        let metadata = opened.metadata().ok()?;
        if Some(identity_of(&metadata)) != identity {
            return None;
        }
        let holder = into.join(number.to_string());
        make_directory(&holder)?;
        let copy = holder.join(path.file_name()?);
        copy_opened(opened, &metadata, &copy, 0, &mut budget)?;
        found.insert(path.to_str()?.to_owned(), copy.to_str()?.to_owned());
    }
    Some(found)
}

/// `path` opened for reading, never through a link at its end and never
/// waiting on a pipe.
fn open(path: &Path) -> Option<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .ok()
}

fn make_directory(path: &Path) -> Option<()> {
    DirBuilder::new().mode(0o700).create(path).ok()
}

fn copy_opened(
    mut opened: File,
    metadata: &Metadata,
    copy: &Path,
    depth: usize,
    budget: &mut Budget,
) -> Option<()> {
    if metadata.is_file() {
        if metadata.nlink() != 1 {
            return None;
        }
        let mode = if metadata.mode() & 0o100 == 0 {
            0o600
        } else {
            0o700
        };
        let mut written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(copy)
            .ok()?;
        let limit = budget.bytes.saturating_add(1);
        let copied = std::io::copy(&mut (&mut opened).take(limit), &mut written).ok()?;
        budget.bytes = budget.bytes.checked_sub(copied)?;
        return Some(());
    }
    if !metadata.is_dir() || depth >= MAX_DEPTH {
        return None;
    }
    make_directory(copy)?;
    // Names are read below the held descriptor, so renaming the folder or
    // replacing it changes nothing here.
    let held = PathBuf::from(format!("/proc/self/fd/{}", opened.as_raw_fd()));
    for entry in std::fs::read_dir(&held).ok()? {
        let name = entry.ok()?.file_name();
        budget.entries = budget.entries.checked_sub(1)?;
        let source = held.join(&name);
        let target = copy.join(&name);
        if std::fs::symlink_metadata(&source)
            .ok()?
            .file_type()
            .is_symlink()
        {
            // The link is read inside the box, which shows only what the box
            // is granted.
            std::os::unix::fs::symlink(std::fs::read_link(&source).ok()?, &target).ok()?;
            continue;
        }
        let child = open(&source)?;
        let metadata = child.metadata().ok()?;
        copy_opened(child, &metadata, &target, depth + 1, budget)?;
    }
    Some(())
}

#[cfg(test)]
#[path = "contained_workspace_sink_pinned_tests.rs"]
mod tests;
