//! Where an in-place edit (`sed_edits`) may write.

use std::path::Path;

/// The part of a resolved target below the root an in-place edit may write:
/// the workspace, or a linked worktree the workspace's own repository
/// registers. That worktree shares the workspace repository's objects,
/// configuration and hooks, and the agent's edit tool already writes there,
/// so a bounded substitution in one of its ordinary files reaches nothing the
/// workspace does not.
pub(super) fn resolved_in_edit_root<'a>(canonical: &'a Path, workspace: &Path) -> Option<&'a Path> {
    if let Ok(resolved) = canonical.strip_prefix(workspace) {
        return Some(resolved);
    }
    let root =
        canonical.ancestors().skip(1).take(64).find(|root| {
            super::super::git_routes::registered_worktree_of_workspace(root, workspace)
        })?;
    canonical.strip_prefix(root).ok()
}
