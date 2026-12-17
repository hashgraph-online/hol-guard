//! `find` walks that remove regenerated cache entries, in a Windows chain.
//!
//! Agents clear stale Python bytecode and tool caches before a test run with
//! `find . -name '*.pyc' -delete`, `find . -type d -name __pycache__ -exec rm
//! -rf {} +` or `find .pytest_cache -type f -delete`. macOS and Linux run the
//! walk in the workspace shell. The Windows sandbox has no `find`, so the
//! planner walks the tree itself, now, and hands the sink the entries the
//! walk reaches as a plain `rm` step. The sink checks every entry again
//! against the root, so an entry that has since become a link, the root or
//! Git's directory is refused rather than followed.
//!
//! Only the shape [`crate::find_regenerated_removal`] already proves is read,
//! narrowed to one `-name` test and one `-type` test, so the same names are
//! the only ones a walk can reach. A walk that reaches a link it would remove,
//! more entries than the bound, or a directory it could not remove whole keeps
//! its review.
use super::remove::{git_name, linked};
use super::{within, Action};
use crate::pretool::sink_peel::{operator, python_resolved, Token};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// The most start paths one walk may name.
const MAX_ROOTS: usize = 4;

/// The most entries a walk may visit before it is refused.
const MAX_ENTRIES: usize = 16_384;

/// The most entries one walk may remove.
const MAX_REMOVALS: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Directory,
}

/// What the walk does to each entry its tests accept.
#[derive(Clone, Copy)]
enum Removal {
    /// `-delete`: a directory goes only once everything under it has gone.
    Delete,
    /// `-exec rm [-r] [-f] {} +` (or `;`).
    Rm { recursive: bool, force: bool },
}

struct Find {
    roots: Vec<String>,
    kind: Option<Kind>,
    name: Option<String>,
    removal: Removal,
}

/// One entry the walk visited.
struct Visited {
    path: PathBuf,
    directory: bool,
    accepted: bool,
    /// A link or Git's directory: the sink refuses a tree that holds one.
    blocked: bool,
}

/// `find <roots> [-type f|d] [-name <name>] (-delete | -exec rm ... {} +)`
/// planned as what it does to the workspace as it is now, or `None` for any
/// other shape. `current` is the directory the step runs in, inside `root`.
///
/// The caller reads this step only where every step before it leaves the
/// root as it is, so the files the walk finds now are the files it finds
/// when the sink reaches it.
pub(super) fn find_removal(tokens: &[Token], current: &Path, root: &Path) -> Option<Action> {
    if tokens.iter().any(|token| operator(token).is_some()) {
        return None;
    }
    let words: Vec<String> = tokens[1..].iter().map(|token| token.0.clone()).collect();
    // The shape the other hosts already prove names only regenerated entries.
    crate::find_regenerated_removal(&words)?;
    let find = parse(&words)?;
    let mut visited: Vec<Visited> = Vec::new();
    let mut missing = Vec::new();
    for spelled in &find.roots {
        let start = current.join(spelled);
        match std::fs::symlink_metadata(&start) {
            Ok(found) if !linked(&found) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(spelled);
                continue;
            }
            _ => return None,
        }
        let start = std::fs::canonicalize(&start).ok()?;
        let inside = start.strip_prefix(root).ok()?;
        if !within(&start, root) || inside.components().any(|part| git_name(part.as_os_str())) {
            return None;
        }
        let name = Path::new(spelled)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(".")
            .to_owned();
        walk(start, name, &find, &mut visited)?;
    }
    if !missing.is_empty() {
        // `find` reports each start path it cannot read and ends with status
        // 1, without removing anything under the others. Only the one-path
        // case is read.
        return match (find.roots.as_slice(), missing.as_slice()) {
            ([only], [_]) => Some(Action::Fail {
                text: format!("find: '{only}': No such file or directory\n"),
                status: 1,
            }),
            _ => None,
        };
    }
    let mut seen = HashSet::new();
    if !visited.iter().all(|entry| seen.insert(entry.path.clone())) {
        // Two start paths reach the same entry; `find` would try it twice.
        return None;
    }
    removals(&visited, find.removal)
}

/// The words of `find`, read as the narrow shape this planner takes.
fn parse(words: &[String]) -> Option<Find> {
    let split = words.iter().position(|word| word.starts_with('-'))?;
    let (roots, expression) = words.split_at(split);
    if roots.is_empty() || roots.len() > MAX_ROOTS || !roots.iter().all(|root| relative(root)) {
        return None;
    }
    let (mut kind, mut name) = (None, None);
    let mut index = 0;
    while let Some(word) = expression.get(index) {
        index += 1;
        match word.as_str() {
            "-type" if kind.is_none() => {
                kind = Some(match expression.get(index)?.as_str() {
                    "f" => Kind::File,
                    "d" => Kind::Directory,
                    _ => return None,
                });
                index += 1;
            }
            "-name" if name.is_none() => {
                let pattern = expression.get(index)?;
                name_matches(pattern, "")?;
                name = Some(pattern.clone());
                index += 1;
            }
            "-delete" if index == expression.len() => {
                return Some(Find {
                    roots: roots.to_vec(),
                    kind,
                    name,
                    removal: Removal::Delete,
                });
            }
            "-exec" => {
                let removal = exec_rm(&expression[index..])?;
                return Some(Find {
                    roots: roots.to_vec(),
                    kind,
                    name,
                    removal,
                });
            }
            _ => return None,
        }
    }
    None
}

/// `rm [-r] [-R] [-f] {} +` (or `;`), ending the expression.
fn exec_rm(words: &[String]) -> Option<Removal> {
    let (program, rest) = words.split_first()?;
    let (terminator, rest) = rest.split_last()?;
    let (marker, options) = rest.split_last()?;
    if program != "rm" || marker != "{}" || !matches!(terminator.as_str(), "+" | ";") {
        return None;
    }
    let (mut recursive, mut force) = (false, false);
    for option in options {
        match option.as_str() {
            "--recursive" => recursive = true,
            "--force" => force = true,
            short if short.len() > 1 && !short.starts_with("--") && short.starts_with('-') => {
                for flag in short[1..].chars() {
                    match flag {
                        'r' | 'R' => recursive = true,
                        'f' => force = true,
                        _ => return None,
                    }
                }
            }
            _ => return None,
        }
    }
    Some(Removal::Rm { recursive, force })
}

/// A start path that stays below the directory the step runs in: relative,
/// no drive, no `..`, and no empty or `.` segment after the first.
fn relative(root: &str) -> bool {
    if root.is_empty() || root.contains([':', '\\']) || root.ends_with('/') {
        return false;
    }
    if root.split('/').any(str::is_empty) {
        return false;
    }
    Path::new(root)
        .components()
        .enumerate()
        .all(|(position, part)| match part {
            Component::Normal(_) => true,
            Component::CurDir => position == 0,
            _ => false,
        })
}

/// Whether `find -name <pattern>` accepts `name`, for the two spellings the
/// regenerated names take: a literal name, or `*` followed by a literal
/// suffix. `None` for any other pattern.
fn name_matches(pattern: &str, name: &str) -> Option<bool> {
    if pattern.contains(['?', '[', ']', '\\']) {
        return None;
    }
    match pattern.strip_prefix('*') {
        Some(suffix) if !suffix.contains('*') => Some(name.ends_with(suffix)),
        Some(_) => None,
        None if pattern.contains('*') => None,
        None => Some(name == pattern),
    }
}

/// Visit `start` and everything below it the way `find` does without `-L`: a
/// link is an entry but is never entered. Git's directory is never entered
/// or removed; a removal whose tree holds one is refused.
fn walk(start: PathBuf, name: String, find: &Find, visited: &mut Vec<Visited>) -> Option<()> {
    let mut pending = vec![(start, name)];
    while let Some((path, name)) = pending.pop() {
        if visited.len() >= MAX_ENTRIES {
            return None;
        }
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        let link = linked(&metadata);
        let directory = metadata.is_dir() && !link;
        let regular = metadata.is_file() && !link;
        let accepted = match find.kind {
            Some(Kind::File) => regular,
            Some(Kind::Directory) => directory,
            None => true,
        } && match &find.name {
            Some(pattern) => name_matches(pattern, &name)?,
            None => true,
        };
        // The sink never removes a link.
        if accepted && link {
            return None;
        }
        if directory {
            for entry in std::fs::read_dir(&path).ok()? {
                let child = entry.ok()?.file_name();
                let text = child.to_str()?.to_owned();
                if git_name(&child) {
                    visited.push(Visited {
                        path: path.join(&child),
                        directory: false,
                        accepted: false,
                        blocked: true,
                    });
                    continue;
                }
                pending.push((path.join(&child), text));
            }
        }
        visited.push(Visited {
            path,
            directory,
            accepted,
            blocked: link,
        });
    }
    Some(())
}

/// The step that removes what the walk's tests accepted.
fn removals(visited: &[Visited], removal: Removal) -> Option<Action> {
    let accepted: Vec<&Visited> = visited.iter().filter(|entry| entry.accepted).collect();
    let directories: Vec<&Visited> = accepted
        .iter()
        .copied()
        .filter(|entry| entry.directory)
        .collect();
    let under_directory = |entry: &Visited| {
        directories.iter().any(|directory| {
            entry.path != directory.path && entry.path.starts_with(&directory.path)
        })
    };
    // The sink refuses a directory whose tree holds a link or a Git directory.
    if visited
        .iter()
        .any(|entry| entry.blocked && under_directory(entry))
    {
        return None;
    }
    let (recursive, force) = match removal {
        Removal::Delete => {
            // A directory is deleted only once it is empty, so everything
            // under it must be accepted too.
            let whole = directories.iter().all(|directory| {
                visited
                    .iter()
                    .filter(|entry| {
                        entry.path != directory.path && entry.path.starts_with(&directory.path)
                    })
                    .all(|entry| entry.accepted)
            });
            if !whole {
                return None;
            }
            (!directories.is_empty(), false)
        }
        Removal::Rm { recursive, force } => {
            if !recursive && !directories.is_empty() {
                return None;
            }
            // `rm -r` of a directory takes what is under it; naming an entry
            // under it as well would fail on the second without `-f`.
            if !force && accepted.iter().any(|entry| under_directory(entry)) {
                return None;
            }
            (recursive, force)
        }
    };
    let mut paths: Vec<PathBuf> = accepted
        .iter()
        .filter(|entry| !under_directory(entry))
        .map(|entry| python_resolved(&entry.path, entry.path.clone()))
        .collect();
    paths.sort();
    if paths.len() > MAX_REMOVALS {
        return None;
    }
    if paths.is_empty() {
        // Nothing matched: `find` prints nothing and ends with status 0.
        return Some(Action::Print {
            text: String::new(),
        });
    }
    Some(Action::Remove {
        paths,
        recursive,
        force,
    })
}

#[cfg(test)]
#[path = "windows_workspace_find_tests.rs"]
mod tests;
