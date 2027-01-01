//! What a settled run no longer keeps.
//!
//! A run that changes one file of a tree leaves the rest of that tree
//! unneeded. Unlinking the rest one file at a time made the run wait for as
//! many unlinks as the project has files. So the few files a record still
//! names are linked into a new tree first, the record is moved to it, and the
//! old tree is dropped whole, which happens in the background.
//!
//! The links are made, and made durable, before the new record is written,
//! and the old tree goes only after it. A crash in between leaves whichever
//! record is in place with every copy it names.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::{Path, PathBuf};

use nix::fcntl::{openat, AtFlags, OFlag, AT_FDCWD};
use nix::sys::stat::Mode;
use nix::unistd::{fsync, linkat};

use crate::at::{self, Kind};
use crate::record::{components, decode, Prior};
use crate::store::CallWriter;
use crate::trees;

/// Copies to remove once the settled record is in place.
pub(crate) struct Dropped {
    /// Trees no kept file is in, each removed whole.
    pub(crate) trees: Vec<PathBuf>,
    /// How many entries those trees hold, at most.
    pub(crate) tree_entries: usize,
    /// Single copies, and unneeded files of a tree that stays.
    pub(crate) blobs: Vec<String>,
}

/// Drops every entry in `unchanged` from the record, and names the copies
/// that are no longer needed.
pub(crate) fn trim(writer: &mut CallWriter, unchanged: &HashSet<Vec<u8>>) -> Dropped {
    let mut blobs = Vec::new();
    let mut unneeded: HashMap<String, Vec<String>> = HashMap::new();
    let mut needed: HashMap<String, Vec<String>> = HashMap::new();
    // Directories and links no tree is named for; any may be in one.
    let mut others = 0;
    writer.retain(|kept| {
        let path = decode(&kept.path).unwrap_or_default();
        let keep = !unchanged.contains(&path);
        if let Prior::File { blob, .. } = &kept.prior {
            let tree = trees::tree_of(blob).map(str::to_owned);
            match (keep, tree) {
                (true, Some(tree)) => needed.entry(tree).or_default().push(blob.clone()),
                (false, Some(tree)) => unneeded.entry(tree).or_default().push(blob.clone()),
                (false, None) => blobs.push(blob.clone()),
                (true, None) => {}
            }
        } else {
            others += 1;
        }
        keep
    });
    let mut dropped = Vec::new();
    let mut tree_entries = others;
    for (tree, files) in unneeded {
        let kept = needed.get(&tree).map_or(&[][..], Vec::as_slice);
        let whole = kept.is_empty() || (kept.len() < files.len() && move_kept(writer, &tree, kept));
        if whole {
            dropped.push(writer.blob_path(&tree));
            // A kept file is linked, not moved, so the old tree has it too.
            tree_entries += files.len() + kept.len();
        } else {
            // A tree that stays holds its unneeded files too: they go, so
            // the journal keeps no more than the record counts.
            blobs.extend(
                files
                    .into_iter()
                    .filter(|blob| trees::parse(blob).is_some_and(|(_, inner)| inner.is_some())),
            );
        }
    }
    Dropped {
        trees: dropped,
        tree_entries,
        blobs,
    }
}

/// Links `kept`, the files of `tree` the record still names, into a new tree
/// and points the record at it. `false` leaves the record on the old tree.
fn move_kept(writer: &mut CallWriter, tree: &str, kept: &[String]) -> bool {
    let (name, target) = writer.new_tree();
    let blobs = writer.blobs_dir().to_path_buf();
    let Some(moved) = link_kept(&blobs, tree, &name, kept) else {
        let _ = std::fs::remove_dir_all(target);
        return false;
    };
    writer.rename_blobs(&moved);
    true
}

fn link_kept(
    blobs: &Path,
    tree: &str,
    name: &str,
    kept: &[String],
) -> Option<HashMap<String, String>> {
    let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC | OFlag::O_DIRECTORY;
    let blobs = openat(AT_FDCWD, blobs, flags, Mode::empty()).ok()?;
    let from = at::open_dir(blobs.as_fd(), tree.as_bytes()).ok()?;
    at::ensure_dir(blobs.as_fd(), name.as_bytes(), 0o700).ok()?;
    let to = at::open_dir(blobs.as_fd(), name.as_bytes()).ok()?;
    let mut made: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut moved = HashMap::new();
    for blob in kept {
        let (_, inner) = trees::parse(blob)?;
        let inner = inner?;
        let parts = components(&inner)?;
        let leaf = parts.last()?;
        make_parents(to.as_fd(), &parts, &mut made)?;
        let source = at::open_parent(from.as_fd(), &parts).ok()??;
        // Only the regular file the capture cloned is moved: a restore
        // opens nothing else.
        let stat = at::stat(source.as_fd(), leaf).ok()??;
        if at::kind(&stat) != Kind::File {
            return None;
        }
        let parent = at::open_parent(to.as_fd(), &parts).ok()??;
        linkat(
            source.as_fd(),
            at::name(leaf),
            parent.as_fd(),
            at::name(leaf),
            AtFlags::empty(),
        )
        .ok()?;
        moved.insert(blob.clone(), trees::file_in_tree(name, &inner));
    }
    // The new names must outlast a crash before a record relies on them.
    for path in &made {
        let parts = components(path)?;
        let parent = at::open_parent(to.as_fd(), &parts).ok()??;
        let dir = at::open_dir(parent.as_fd(), parts.last()?).ok()?;
        fsync(dir.as_fd()).ok()?;
    }
    fsync(to.as_fd()).ok()?;
    fsync(blobs.as_fd()).ok()?;
    Some(moved)
}

/// Makes the directories above the last of `parts` under `tree`, once each.
fn make_parents(tree: BorrowedFd<'_>, parts: &[&[u8]], made: &mut BTreeSet<Vec<u8>>) -> Option<()> {
    for depth in 1..parts.len() {
        let path = parts[..depth].join(&b'/');
        if made.contains(&path) {
            continue;
        }
        let parent = at::open_parent(tree, &parts[..depth]).ok()??;
        at::ensure_dir(parent.as_fd(), parts[depth - 1], 0o700).ok()?;
        made.insert(path);
    }
    Some(())
}

#[cfg(test)]
#[path = "settle_trees_tests.rs"]
mod tests;
