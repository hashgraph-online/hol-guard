//! A recursive `grep` whose tree the walk proves whole.

use super::super::{sibling, tree, ReadContext};

/// An include only narrows what a recursive search opens, so a tree the walk
/// proves whole needs no proof of what the globs select. That covers globs
/// such as `*.test.*`, whose second wildcard BSD grep may match across a
/// separator, and globs holding a separator, which `grep` matches against a
/// name this walk does not render.
pub(super) fn proven(
    targets: &[&str],
    context: ReadContext<'_>,
    excluded_directories: &[&str],
) -> bool {
    targets.iter().all(|target| {
        // A `~` root is the tree proven here only when the shell expands it
        // from the home Guard vetted. No shell expands it on Windows, where
        // `grep` opens a literal `~` directory below the working directory.
        (!target.starts_with('~') || (!cfg!(windows) && context.shell_home_matches))
            && (tree::safe_recursive_target_excluding(
                target,
                context,
                &[],
                excluded_directories,
                true,
                false,
            ) || sibling::grep_walk_root(
                target,
                context,
                &[],
                excluded_directories,
                true,
                None,
            ))
    })
}
