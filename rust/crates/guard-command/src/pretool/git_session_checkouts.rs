//! Which folders belong to the repository a session works in.
//!
//! A library folder inside any worktree of that repository is the session's to
//! write. The set is read from the repository's own records, and one that
//! cannot be read in full is reported as unknown rather than as a shorter set.

use super::regular_file::read_small_regular_no_follow;
use super::worktree_writes::{bounded_git_metadata, linked_worktree_dirs};
use crate::runtime_read_paths::canonicalize_text;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Linked worktrees one repository may register before the set is unknown.
const MAX_WORKTREES: usize = 256;

/// A configuration larger than this is not read.
const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;

/// Whether nothing is at `path`. An error other than "not found" is unknown,
/// and counts as something.
fn absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == ErrorKind::NotFound)
}

/// Whether Git, started in `folder`, finds no repository: neither `folder`
/// nor any folder above it holds a `.git`, or the `HEAD` that marks a folder
/// which is itself a bare repository.
pub(super) fn no_checkout_around(folder: &Path) -> bool {
    folder.is_absolute()
        && folder
            .ancestors()
            .all(|folder| absent(&folder.join(".git")) && absent(&folder.join("HEAD")))
}

/// The resolved root of every worktree, main and linked, of every repository
/// around a session's folder, given as reported and as resolved. `None` when
/// there is no repository or its worktrees cannot all be told.
pub(super) fn worktrees_around(reported: &Path, resolved: &Path) -> Option<Vec<PathBuf>> {
    let mut worktrees = Vec::new();
    for folder in reported.ancestors().chain(resolved.ancestors()) {
        let marker = folder.join(".git");
        if absent(&marker) {
            continue;
        }
        let kind = fs::symlink_metadata(&marker).ok()?;
        let root = canonicalize_text(folder).ok()?;
        let common = if kind.is_dir() {
            root.join(".git")
        } else if kind.is_file() {
            linked_worktree_dirs(&root)?.0
        } else {
            return None;
        };
        worktrees.push(root);
        registered_worktrees(&common, &mut worktrees)?;
    }
    (!worktrees.is_empty()).then_some(worktrees)
}

/// Add the main worktree of the repository in `common`, a resolved `.git`
/// folder, and each linked worktree it registers.
fn registered_worktrees(common: &Path, worktrees: &mut Vec<PathBuf>) -> Option<()> {
    let configuration =
        read_small_regular_no_follow(&common.join("config"), MAX_CONFIG_BYTES).ok()?;
    let configuration = configuration.to_ascii_lowercase();
    // `core.worktree` puts the files somewhere else, and an included or
    // per-worktree configuration could set it.
    if configuration.contains("worktree")
        || configuration.contains("include")
        || !absent(&common.join("config.worktree"))
        || !absent(&common.join("commondir"))
    {
        return None;
    }
    worktrees.push(common.parent()?.to_path_buf());
    let registry = common.join("worktrees");
    if absent(&registry) {
        return Some(());
    }
    if !fs::symlink_metadata(&registry).ok()?.is_dir() {
        return None;
    }
    for (index, entry) in fs::read_dir(&registry).ok()?.enumerate() {
        let entry = entry.ok()?;
        if index >= MAX_WORKTREES || !entry.file_type().ok()?.is_dir() {
            return None;
        }
        let record = entry.path();
        // A worktree that was moved or removed leaves a record that no longer
        // leads to it, and where its files are now is unknown.
        let marker = record.join(bounded_git_metadata(&record.join("gitdir"))?.trim());
        let root = canonicalize_text(marker.parent()?).ok()?;
        if !absent(&record.join("config.worktree"))
            || linked_worktree_dirs(&root)? != (common.to_path_buf(), record)
        {
            return None;
        }
        worktrees.push(root);
    }
    Some(())
}

/// Whether neither folder holds the other, by the identity of each folder on
/// the way up, so another spelling of the same place does not count as apart.
#[cfg(unix)]
pub(super) fn lies_apart(library: &Path, worktree: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let identity = |folder: &Path| {
        fs::metadata(folder)
            .ok()
            .map(|metadata| (metadata.dev(), metadata.ino()))
    };
    let holds = |outer: &Path, inner: &Path| {
        let outer = identity(outer)?;
        let inner: Option<Vec<_>> = inner.ancestors().map(identity).collect();
        Some(inner?.contains(&outer))
    };
    let apart = |library: &Path, worktree: &Path| {
        Some(!holds(worktree, library)? && !holds(library, worktree)?)
    };
    fs::canonicalize(library)
        .ok()
        .zip(fs::canonicalize(worktree).ok())
        .and_then(|(library, worktree)| apart(&library, &worktree))
        .unwrap_or(false)
}

/// Without folder identities nothing is proven apart.
#[cfg(not(unix))]
pub(super) fn lies_apart(_library: &Path, _worktree: &Path) -> bool {
    false
}

#[cfg(all(test, unix))]
#[path = "git_session_checkouts_tests.rs"]
mod tests;
