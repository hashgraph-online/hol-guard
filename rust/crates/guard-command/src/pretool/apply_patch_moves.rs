//! Proof for a file rename inside a Codex `apply_patch` body.
//!
//! Codex renames a file with `*** Move to: ` right below its
//! `*** Update File: ` header: it writes the edited text under the new name
//! and removes the old file. That is a workspace `mv` plus an ordinary edit,
//! so it is held to the rules of both. The old name must be a regular file the
//! patch could also delete and an agent could also read, so a private file
//! cannot come back under a harmless name. The new name must be free, inside
//! the workspace and an ordinary write target, so nothing is replaced.
//!
//! The moved text itself is not in the patch, and the screens of written text
//! read only the rows a patch adds. A CI workflow runs with the project's
//! secrets once it is pushed, and a `package.json` runs its install scripts
//! for everyone who installs it. So a rename may not turn another file into
//! either of them.

use std::path::Path;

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
            deletes_workspace_file(source, &workspace)
                && bounded_file_read_target(source, home_dir, cwd)
                && free_workspace_name(destination, &workspace)
                && [ci_workflow_path, manifest].iter().all(|kind| {
                    !is_a(*kind, destination, &workspace) || is_a(*kind, source, &workspace)
                })
                && named_once(&targets, source, &workspace)
                && named_once(&targets, destination, &workspace)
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

/// Whether nothing at all has this name yet, not even a link, and it lies
/// inside the workspace once the folders above it are resolved.
fn free_workspace_name(name: &str, workspace: &Path) -> bool {
    let joined = workspace.join(name);
    matches!(joined.symlink_metadata(), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        && canonical_write_target(&joined).is_some_and(|canonical| canonical.starts_with(workspace))
}

/// Whether the name, or the file it resolves to, is one of this kind. Many
/// disks ignore case, so the name counts in any.
fn is_a(kind: fn(&str) -> bool, name: &str, workspace: &Path) -> bool {
    let named = |name: &str| kind(&name.to_ascii_lowercase());
    named(name)
        || canonical_write_target(&workspace.join(name))
            .is_none_or(|canonical| named(&canonical.to_string_lossy()))
}

/// Whether one header alone names this file. A second one would edit a file
/// the rename has already taken away or write over the one it has just made.
/// Names that differ only in case are the same file on many disks.
fn named_once(targets: &[PatchTarget], name: &str, workspace: &Path) -> bool {
    let resolved = |name: &str| {
        canonical_write_target(&workspace.join(name))
            .map(|path| path.to_string_lossy().to_lowercase())
    };
    let Some(own) = resolved(name) else {
        return false;
    };
    let same = targets
        .iter()
        .filter(|target| resolved(&target.path).is_none_or(|other| other == own));
    same.count() == 1
}

#[cfg(test)]
#[path = "apply_patch_moves_tests.rs"]
mod tests;
