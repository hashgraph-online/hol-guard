//! Proof for a file rename inside a Codex `apply_patch` body.
//!
//! Codex renames a file with `*** Move to: ` right below its
//! `*** Update File: ` header: it writes the edited text under the new name
//! and removes the old file. That is a workspace `mv` plus an ordinary edit,
//! so it is held to the rules of both. The old name must be a regular file the
//! patch could also delete and an agent could also read, so a private file
//! cannot come back under a harmless name. The new name must be free, inside
//! the workspace and an ordinary write target, so nothing is replaced. Neither
//! name may run through a link, so the file that moves is the one the patch
//! spells.
//!
//! The moved text itself is not in the patch, and the screens of written text
//! read only the rows a patch adds. A CI workflow runs with the project's
//! secrets once it is pushed, and a `package.json` runs its install scripts
//! for everyone who installs it. So a rename that ends on either of them is
//! always asked about: a copy of the same kind elsewhere in the project may
//! never have run before.

use std::path::{Component, Path, PathBuf};

use super::super::ci_workflow_writes::ci_workflow_path;
use super::super::install_script_writes::manifest;
use super::super::read_paths::bounded_file_read_target;
use super::super::worktree_writes::canonical_write_target;
use super::{deletes_workspace_file, ordinary_targets, patch_paths, PatchTarget};
use super::{MOVE_TO, UPDATE_FILE};

/// True when a patch renames at least one file and every file it names, on
/// either side of a rename, is an ordinary one.
pub(super) fn routine_renames(patch: &str, home_dir: Option<&str>, cwd: Option<&str>) -> bool {
    let Some(workspace) = cwd.and_then(|root| std::fs::canonicalize(root).ok()) else {
        return false;
    };
    let Some(targets) = patch_paths(patch, true) else {
        return false;
    };
    let Some(renames) = renames(patch) else {
        return false;
    };
    ordinary_targets(&targets, home_dir, cwd, true)
        && renames.iter().all(|(source, destination)| {
            let paths = [source, destination].map(|name| plain_path(name, cwd, &workspace));
            let [Some(old), Some(new)] = paths else {
                return false;
            };
            deletes_workspace_file(source, &workspace)
                && bounded_file_read_target(source, home_dir, cwd)
                && free_name(&new)
                && !runs_later(&new)
                && apart_from_others(&targets, &old, &workspace)
                && apart_from_others(&targets, &new, &workspace)
        })
}

/// Each `(old, new)` pair of a patch `patch_paths` has already accepted, or
/// `None` when it renames nothing or a move does not follow its own update
/// header. Codex takes a move only there.
fn renames(patch: &str) -> Option<Vec<(&str, &str)>> {
    let mut renames = Vec::new();
    let mut updated = None;
    for line in patch.lines() {
        let line = line.trim_end();
        if let Some(destination) = line.strip_prefix(MOVE_TO) {
            renames.push((updated.take()?, destination));
        } else {
            updated = line.strip_prefix(UPDATE_FILE);
        }
    }
    (!renames.is_empty()).then_some(renames)
}

/// Whether nothing at all has this name yet, not even a link.
fn free_name(path: &Path) -> bool {
    matches!(path.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// Whether a file of this name is run for others later on. Many disks ignore
/// case, so the name counts in any.
fn runs_later(path: &Path) -> bool {
    let name = path.to_string_lossy().to_ascii_lowercase();
    ci_workflow_path(&name) || manifest(&name)
}

/// The file a name stands for, when the name spells its place below the
/// workspace exactly: no link on the way, no other case, and nothing after the
/// file name, where Codex would look for a folder. The workspace folder itself
/// may be reached through a link.
fn plain_path(name: &str, cwd: Option<&str>, workspace: &Path) -> Option<PathBuf> {
    let supplied = Path::new(name);
    let below = [Path::new(cwd?), workspace]
        .iter()
        .find_map(|root| supplied.strip_prefix(root).ok())
        .unwrap_or(supplied);
    let resolved = canonical_write_target(&workspace.join(name))?;
    let last = name.rsplit(['/', '\\']).next()?;
    (below.is_relative()
        && same_on_windows(below)
        && resolved.starts_with(workspace)
        && workspace.join(below) == resolved
        && resolved.file_name().is_some_and(|name| name == last))
    .then_some(resolved)
}

/// Whether Windows also opens the name that is written. It drops a dot or a
/// space at the end of a name and takes a colon for a data stream, so
/// `AGENTS.md.` would land on `AGENTS.md` after the protected names were
/// compared. No ordinary project file needs such a name on any system.
fn same_on_windows(below: &Path) -> bool {
    below.components().all(|part| match part {
        Component::Normal(name) => name
            .to_str()
            .is_some_and(|name| !name.ends_with(['.', ' ']) && !name.contains(':')),
        _ => true,
    })
}

/// Whether no other header names this file, a folder above it or a path below
/// it. A second one would edit a file the rename has already taken away, write
/// over the one it has just made, or need a folder where a file now lies.
/// Names that differ only in case are the same on many disks.
fn apart_from_others(targets: &[PatchTarget], own: &Path, workspace: &Path) -> bool {
    let folded = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
    let own = folded(own);
    let touching = targets.iter().filter(|target| {
        canonical_write_target(&workspace.join(&target.path)).is_none_or(|other| {
            let other = folded(&other);
            other.starts_with(&own) || own.starts_with(&other)
        })
    });
    touching.count() == 1
}

#[cfg(test)]
#[path = "apply_patch_moves_tests.rs"]
mod tests;
