//! Where an in-place edit (`sed_edits`) may write.

use std::path::Path;

/// The part of a resolved target below the root an in-place edit may write:
/// the workspace, or a linked worktree the workspace's own repository
/// registers. That worktree shares the workspace repository's objects,
/// configuration and hooks, and the agent's edit tool already writes there,
/// so a bounded substitution in one of its ordinary files reaches nothing the
/// workspace does not.
/// Returns that root with the part below it.
pub(super) fn resolved_in_edit_root<'a>(
    canonical: &'a Path,
    workspace: &'a Path,
) -> Option<(&'a Path, &'a Path)> {
    if let Ok(resolved) = canonical.strip_prefix(workspace) {
        return Some((workspace, resolved));
    }
    let root =
        canonical.ancestors().skip(1).take(64).find(|root| {
            super::super::git_routes::registered_worktree_of_workspace(root, workspace)
        })?;
    Some((root, canonical.strip_prefix(root).ok()?))
}

/// Whether an absolute spelling names `root` literally, name for name, before
/// the `tail` the file resolves to. Every name the spelling holds is then
/// either a root name or a resolved name, so a link or a hidden name cannot
/// sit anywhere in it, and a `.` or `..` the path parser would drop is
/// refused from the raw text. The drive is compared by its letter alone: on
/// Windows the resolved root carries the `\\?\` form a spelling never has.
pub(super) fn spelled_at_root(value: &str, root: &Path, tail: &Path) -> bool {
    use std::path::Component;
    if value
        .split(['/', '\\'])
        .any(|part| part == "." || part == "..")
    {
        return false;
    }
    let names = |path: &Path| -> Vec<String> {
        path.components()
            .filter_map(|component| match component {
                Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect()
    };
    let drive = |path: &Path| match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            std::path::Prefix::Disk(letter) | std::path::Prefix::VerbatimDisk(letter) => {
                Some(Some(letter.to_ascii_uppercase()))
            }
            _ => None,
        },
        _ => Some(None),
    };
    if drive(Path::new(value)).is_none() || drive(Path::new(value)) != drive(root) {
        return false;
    }
    let spelled = names(Path::new(value));
    let mut expected = names(root);
    expected.extend(names(tail));
    spelled.len() == expected.len()
        && spelled.iter().zip(&expected).all(|(left, right)| {
            if cfg!(windows) {
                left.eq_ignore_ascii_case(right)
            } else {
                left == right
            }
        })
}
