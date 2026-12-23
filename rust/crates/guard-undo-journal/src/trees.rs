//! Whole directories kept in one step.
//!
//! Cloning a workspace one file at a time costs a file system operation per
//! file, which outgrows the capture budget in an ordinary repository. APFS
//! clones a whole directory in one call, so the macOS snapshot clones every
//! directory that holds nothing it leaves out as one tree blob, named
//! `t<n>`. A file in it is kept as `t<n>:<hex of its path in the tree>`.
//!
//! A tree blob is read one component at a time without following a link, so
//! a directory swapped for a link before the clone cannot make a restore read
//! a file outside the tree.
//!
//! Trees a settled record no longer names are renamed out of the call into a
//! staging name, which expiry already removes, and removed in the background,
//! so a run does not wait for thousands of unlinks.

use std::fs::{self, File};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use nix::fcntl::{openat, OFlag, AT_FDCWD};
use nix::sys::stat::Mode;
use nix::unistd::{unlinkat, UnlinkatFlags};

use crate::at;
use crate::record::{components, decode, encode};
use crate::store::{new_call_id, STAGING_PREFIX};

const TREE_PREFIX: char = 't';
const TREE_SEPARATOR: char = ':';

fn plain(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_digit())
}

/// The blob name of a tree.
pub(crate) fn tree_name(number: u64) -> String {
    format!("{TREE_PREFIX}{number}")
}

/// The blob name of the file at `inner`, relative to the tree `tree`.
pub(crate) fn file_in_tree(tree: &str, inner: &[u8]) -> String {
    format!("{tree}{TREE_SEPARATOR}{}", encode(inner))
}

/// The tree a blob name keeps its file in, if it names one.
pub(crate) fn tree_of(blob: &str) -> Option<&str> {
    blob.split_once(TREE_SEPARATOR).map(|(tree, _)| tree)
}

/// A blob name split into the blob file or tree it lives in and, for a tree,
/// the decoded path inside it. `None` for a name no capture writes.
pub(crate) fn parse(blob: &str) -> Option<(&str, Option<Vec<u8>>)> {
    if plain(blob) {
        return Some((blob, None));
    }
    let (tree, inner) = blob.split_once(TREE_SEPARATOR)?;
    let number = tree.strip_prefix(TREE_PREFIX)?;
    let inner = decode(inner)?;
    (plain(number) && components(&inner).is_some()).then_some((tree, Some(inner)))
}

/// Opens a kept file's bytes: `name` under the call's `blobs` directory.
/// No component under `blobs` is followed if it is a link.
pub(crate) fn open(blobs: &Path, name: &str) -> Option<File> {
    let (head, inner) = parse(name)?;
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let Some(inner) = inner else {
        return openat(AT_FDCWD, &blobs.join(head), flags, Mode::empty())
            .ok()
            .map(File::from);
    };
    let tree = openat(
        AT_FDCWD,
        &blobs.join(head),
        flags | OFlag::O_DIRECTORY,
        Mode::empty(),
    )
    .ok()?;
    let parts = components(&inner)?;
    let parent = at::open_parent(tree.as_fd(), &parts).ok()??;
    let leaf = parts.last()?;
    at::open_file(parent.as_fd(), leaf).ok()
}

/// Removes a kept blob through a verified parent directory descriptor. The
/// tree and every nested parent must be real directories, not links from
/// workspace contents that changed after the snapshot walk. The final unlink
/// never follows a leaf link either.
pub(crate) fn prune_file(blobs: &Path, name: &str) -> Option<()> {
    let (head, inner) = parse(name)?;
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_DIRECTORY;
    let blobs = openat(AT_FDCWD, blobs, flags, Mode::empty()).ok()?;
    let Some(inner) = inner else {
        return unlinkat(blobs.as_fd(), head, UnlinkatFlags::NoRemoveDir).ok();
    };
    let tree = at::open_dir(blobs.as_fd(), head.as_bytes()).ok()?;
    let parts = components(&inner)?;
    let parent = at::open_parent(tree.as_fd(), &parts).ok()??;
    unlinkat(
        parent.as_fd(),
        at::name(parts.last()?),
        UnlinkatFlags::NoRemoveDir,
    )
    .ok()
}

/// Clones the directory open at `source` to `target`, in one call. `false`
/// leaves `target` absent or partial; the caller removes it and keeps the
/// files one at a time instead.
#[cfg(target_os = "macos")]
pub(crate) fn clone_tree(source: BorrowedFd<'_>, target: &Path) -> bool {
    rustix::fs::fclonefileat(
        source,
        rustix::fs::CWD,
        target,
        rustix::fs::CloneFlags::NOFOLLOW,
    )
    .is_ok()
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn clone_tree(_source: BorrowedFd<'_>, _target: &Path) -> bool {
    false
}

/// Opens the directory at `path` under `root`, when it is still the
/// directory with inode `ino` the walk saw.
pub(crate) fn open_same_dir(root: BorrowedFd<'_>, path: &[u8], ino: u64) -> Option<OwnedFd> {
    let dir = match components(path) {
        None => nix::unistd::dup(root).ok()?,
        Some(parts) => {
            let parent = at::open_parent(root, &parts).ok()??;
            at::open_dir(parent.as_fd(), parts.last()?).ok()?
        }
    };
    let stat = nix::sys::stat::fstat(dir.as_fd()).ok()?;
    (stat.st_ino == ino).then_some(dir)
}

/// Moves `path`, a directory under `session`, to a staging name in it, which
/// expiry removes, and removes it in the background. When the rename fails,
/// it is removed here.
pub(crate) fn discard_dir(path: &Path, session: &Path) {
    let staging: Option<PathBuf> = new_call_id()
        .ok()
        .map(|id| session.join(format!("{STAGING_PREFIX}{id}")));
    let Some(staging) = staging.filter(|staging| fs::rename(path, staging).is_ok()) else {
        let _ = fs::remove_dir_all(path);
        return;
    };
    let spawned = std::thread::Builder::new()
        .name("undo-journal-discard".to_owned())
        .spawn({
            let staging = staging.clone();
            move || {
                let _ = fs::remove_dir_all(staging);
            }
        });
    if spawned.is_err() {
        let _ = fs::remove_dir_all(staging);
    }
}

#[cfg(test)]
#[path = "trees_tests.rs"]
mod tests;
