//! `find` walks that remove only what Python and test tools regenerate.
//!
//! Agents clear stale bytecode and tool caches before a run with
//! `find . -name '*.pyc' -delete` or `find . -type d -name __pycache__ -exec
//! rm -rf {} +`. Each found entry is removed the way a plain `rm` of it would
//! be, and a name test that admits only regenerated names bounds the loss to
//! those entries. Every test the expression carries is joined by AND, and a
//! prune branch only takes directories out of the walk.
//!
//! A non-recursive removal (`-delete`, `rm`, `rm -f`) may name any
//! regenerated file or directory: `-delete` and `rm` leave a directory that
//! is not empty in place. A recursive `rm -r` removes a directory's contents
//! too, so it is accepted only for cache directories whose whole contents the
//! tools write. A directory merely named `x.pyc` keeps the review.
//!
//! A walk whose every root is itself a cache directory (`find .pytest_cache
//! -type f -delete`) needs no name test: everything it can reach is cache
//! content. It removes what `rm -r` of those roots would, so it is read as
//! recursive and held to the same proof that Git keeps nothing there.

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

/// Directories whose entire contents a tool writes and rewrites.
pub(crate) const CACHE_DIRECTORIES: [&str; 5] = [
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
];

/// A `find` that removes only regenerated entries.
pub(crate) struct FindRemoval<'a> {
    /// The roots and tests before `-delete` or `-exec`.
    pub walk: &'a [String],
    /// The regenerated name that bounds the walk.
    pub name: &'a str,
    /// The program `-exec` starts (`rm`), or `None` for `-delete`.
    pub exec: Option<&'a str>,
    /// Whether that program removes a directory's contents too, or the walk
    /// covers a cache directory's whole contents.
    pub recursive: bool,
    /// Whether the roots themselves are the cache directories that bound the
    /// walk, rather than a name test below them.
    pub cache_roots: bool,
}

/// `find ROOTS WALK -delete`, or `find ROOTS WALK -exec rm [OPTIONS] {} +`
/// (or `\;`), where the walk can match only regenerated names. Recognizes the
/// shape only; workspace containment still holds each root to the workspace
/// and runs the removal in the sandbox.
pub(crate) fn find_regenerated_removal(arguments: &[String]) -> Option<FindRemoval<'_>> {
    let (walk, exec, recursive) = match arguments.split_last()? {
        (last, walk) if last == "-delete" => (walk, None, false),
        _ => exec_rm(arguments)?,
    };
    let shape = crate::read_only_fanout::find_shape(walk)?;
    if shape.print0 || shape.roots.iter().any(|root| unexpanded(root)) {
        return None;
    }
    if let Some(name) = cache_root(shape.roots) {
        return Some(FindRemoval {
            walk,
            name,
            exec,
            recursive: true,
            cache_roots: true,
        });
    }
    let allowed: &[&str] = if recursive {
        &CACHE_DIRECTORIES
    } else {
        &REGENERATED
    };
    let listed = |pattern: &str| {
        allowed
            .iter()
            .any(|name| name.eq_ignore_ascii_case(pattern))
    };
    let name = shape
        .patterns
        .iter()
        .copied()
        .find(|pattern| listed(pattern))
        .or_else(|| {
            shape
                .name_groups
                .iter()
                .find(|group| !group.is_empty() && group.iter().all(|name| listed(name)))
                .map(|group| group[0])
        })?;
    Some(FindRemoval {
        walk,
        name,
        exec,
        recursive,
        cache_roots: false,
    })
}

/// The cache directory name every root ends in, when each does.
fn cache_root(roots: &[String]) -> Option<&'static str> {
    let name = |root: &String| {
        let last = root.trim_end_matches('/').rsplit('/').next()?;
        CACHE_DIRECTORIES
            .iter()
            .copied()
            .find(|cache| cache.eq_ignore_ascii_case(last))
    };
    let first = name(roots.first()?)?;
    roots
        .iter()
        .all(|root| name(root).is_some())
        .then_some(first)
}

/// `-exec rm OPTIONS {} +` (or `;`) as the walk's only action: the walk and
/// whether `rm` recurses. Only `-r`, `-R`, `-f` and `-v` (alone, combined or
/// spelled long) are read; any other word keeps the review.
fn exec_rm(arguments: &[String]) -> Option<(&[String], Option<&str>, bool)> {
    let at = arguments.iter().position(|argument| argument == "-exec")?;
    let (terminator, body) = arguments[at + 1..].split_last()?;
    let (marker, child) = body.split_last()?;
    let (program, options) = child.split_first()?;
    if !matches!(terminator.as_str(), "+" | ";") || marker != "{}" || program != "rm" {
        return None;
    }
    let mut recursive = false;
    for option in options {
        match option.as_str() {
            "--recursive" => recursive = true,
            "--force" | "--verbose" => {}
            short if short.len() > 1 && short.starts_with('-') && !short.starts_with("--") => {
                for flag in short[1..].chars() {
                    match flag {
                        'r' | 'R' => recursive = true,
                        'f' | 'v' => {}
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }
    Some((&arguments[..at], Some(program.as_str()), recursive))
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
#[path = "parser_find_removal_tests.rs"]
mod tests;
