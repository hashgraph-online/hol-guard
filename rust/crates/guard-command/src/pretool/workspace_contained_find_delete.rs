//! `find ROOTS -name '*.pyc' -delete`: removing Python bytecode and caches.
//!
//! Agents clear stale bytecode before a test run with `find . -name '*.pyc'
//! -delete` or `find . -type d -name __pycache__ -delete`. The removal is the
//! one a plain `rm -f` of each file makes, which already runs in the workspace
//! sandbox. `-delete` removes only the entries the expression matches, never a
//! directory's other contents (a matched directory that is not empty stays),
//! so a name test that admits only regenerated files bounds the loss to those
//! files. Every test the expression carries is joined by AND, a prune branch
//! only takes directories out of the walk, and the reach check still holds
//! each root to the workspace.

/// Names Python and the common test tools write and rewrite on their own.
const REGENERATED: [&str; 8] = [
    "*.pyc",
    "*.pyo",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".DS_Store",
];

fn regenerated(pattern: &str) -> bool {
    REGENERATED
        .iter()
        .any(|name| name.eq_ignore_ascii_case(pattern))
}

/// Whether `arguments` (a `find` segment's words) end in `-delete` and the
/// walk before it can match only regenerated names.
pub(super) fn regenerated_only(arguments: &[String]) -> bool {
    deleted_name(arguments).is_some()
}

/// The regenerated name that bounds a `find ... -delete` walk: a plain name
/// test, or the first choice of a group whose every choice is regenerated.
fn deleted_name(arguments: &[String]) -> Option<&str> {
    let (last, walk) = arguments.split_last()?;
    if last != "-delete" {
        return None;
    }
    let shape = crate::read_only_fanout::find_shape(walk)?;
    if shape.print0 || shape.roots.iter().any(|root| unexpanded(root)) {
        return None;
    }
    shape
        .patterns
        .iter()
        .copied()
        .find(|pattern| regenerated(pattern))
        .or_else(|| {
            shape
                .name_groups
                .iter()
                .find(|group| !group.is_empty() && group.iter().all(|name| regenerated(name)))
                .map(|group| group[0])
        })
}

/// The files a `find ... -exec sed -i ... {} +` edits or a `find ...
/// -delete` removes, spelled as the glob that names them: each root joined
/// with the name test that bounds the walk, or the bare root when it has
/// none. `find . -name '*.py' -exec sed -i` then reads as `sed -i ./*.py`, an
/// edit the wipe screen lets through, and `find . -type f -exec sed -i` as an
/// edit of the whole root, which it does not.
pub(super) fn found_targets(segment: &crate::CommandSegmentV1) -> Option<Vec<String>> {
    if segment.executable.as_deref() != Some("find") {
        return None;
    }
    let arguments = &segment.arguments;
    let (walk, name) = match deleted_name(arguments) {
        Some(name) => (&arguments[..arguments.len() - 1], Some(name)),
        None => {
            crate::find_exec_sed(arguments)?;
            let at = arguments.iter().position(|word| word == "-exec")?;
            (&arguments[..at], None)
        }
    };
    let shape = crate::read_only_fanout::find_shape(walk)?;
    let name = name.or_else(|| shape.patterns.first().copied());
    Some(
        shape
            .roots
            .iter()
            .map(|root| match name {
                Some(name) => format!("{}/{name}", root.trim_end_matches('/')),
                None => root.clone(),
            })
            .collect(),
    )
}

/// A root the shell or find would read differently from its spelling, or one
/// that is not a relative path below the shell's directory.
fn unexpanded(root: &str) -> bool {
    root.is_empty()
        || root.starts_with('/')
        || root.contains(['$', '`', '~', '*', '?', '[', '{', '\\'])
        || root.split('/').any(|part| part == "..")
}

#[cfg(test)]
#[path = "workspace_contained_find_delete_tests.rs"]
mod tests;
