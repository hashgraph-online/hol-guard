//! The one project a command works in when the session is open on a folder
//! that only holds projects.
//!
//! Such a folder is no project itself, and a sandbox rooted there would have to
//! search every project in it. A command that enters one of them and names no
//! path in the others is run from that project, as a command that enters a
//! repository beside the session's own already is.
//!
//! The answer is read from the command's text and the folders it names, never
//! from saved state, because the hook and the launch ask at different times
//! and must agree. A path this reading misses is no danger: the sandbox around
//! the one project denies it.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// A folder holding one of these is a project, so it keeps its own sandbox.
const PROJECT_MARKERS: [&str; 11] = [
    ".git",
    "package.json",
    "pnpm-workspace.yaml",
    "pyproject.toml",
    "pytest.ini",
    "setup.cfg",
    "setup.py",
    "tox.ini",
    "Cargo.toml",
    "go.mod",
    "deno.json",
];
/// Longer text keeps the session folder.
const MAX_TEXT: usize = 64 * 1024;
const MAX_WORDS: usize = 2_048;

/// The repository inside `workspace` that `command` enters first and stays in.
///
/// `None` keeps the session folder: when that folder is a project or lies in
/// one, when the `cd` is not spelled in full, when the repository is hidden or
/// belongs to another account, and when the text names anything else in the
/// session folder.
pub(in crate::pretool) fn nested_project(
    command: &str,
    workspace: &Path,
    home: &str,
) -> Option<PathBuf> {
    // Only Unix hosts have a workspace sandbox to root.
    if !cfg!(unix) || command.len() > MAX_TEXT {
        return None;
    }
    let (spelled, rest) = super::contained_wrapper_plan::leading_cd(command, home)?;
    let directory = std::fs::canonicalize(spelled).ok()?;
    let inside = std::fs::canonicalize(workspace).ok()?;
    if directory == inside || !directory.starts_with(&inside) || !directory.is_dir() {
        return None;
    }
    let real_home = std::fs::canonicalize(home).ok()?;
    if real_home.starts_with(&inside) || !outside_projects(&inside) {
        return None;
    }
    let root = super::contained_wrapper::sibling_project_root(&directory, home)?;
    let root = std::fs::canonicalize(root).ok()?;
    let visible = |base: &Path| {
        root.strip_prefix(base).map_or(true, |below| {
            !below
                .iter()
                .any(|part| part.as_encoded_bytes().starts_with(b"."))
        })
    };
    let in_repository_data = directory.iter().any(|part| part == ".git");
    (root != inside
        && root.starts_with(&inside)
        && visible(&real_home)
        && visible(&inside)
        && !in_repository_data
        && !names_another_place(rest, &directory, &root, &inside, home))
    .then_some(root)
}

/// Whether `folder` is neither a project nor inside one. A folder that cannot
/// be looked into may be one.
pub(in crate::pretool) fn outside_projects(folder: &Path) -> bool {
    let absent = |path: PathBuf| {
        path.symlink_metadata()
            .is_err_and(|error| error.kind() == ErrorKind::NotFound)
    };
    let bare = ["HEAD", "objects", "refs"]
        .iter()
        .all(|name| !absent(folder.join(name)));
    !bare
        && folder.ancestors().all(|directory| {
            PROJECT_MARKERS
                .iter()
                .all(|name| absent(directory.join(name)))
        })
}

/// Whether `command` names a path in `inside` but not in `root`, `inside`
/// itself or a folder around it. Relative words are read from `directory`,
/// where the first `cd` leads.
fn names_another_place(
    command: &str,
    directory: &Path,
    root: &Path,
    inside: &Path,
    home: &str,
) -> bool {
    let text = command.replace("${HOME}", home).replace("$HOME", home);
    let plain = |c: char| c.is_alphanumeric() || "_./~@+-".contains(c);
    let mut words = 0;
    let mut quote = None;
    let mut previous = "";
    let mut before = ' ';
    let mut rest = text.as_str();
    while let Some(start) = rest.find(plain) {
        before = rest[..start].chars().next_back().unwrap_or(before);
        quote = quote_after(quote, &rest[..start]);
        let tail = &rest[start..];
        let end = tail.find(|c| !plain(c)).unwrap_or(tail.len());
        let word = &tail[..end];
        rest = &tail[end..];
        let next = rest.chars().next();
        words += 1;
        if words > MAX_WORDS {
            return true;
        }
        // Each of these goes back to a folder the text does not spell.
        if matches!(word, "popd" | "OLDPWD" | "~-") || (previous == "cd" && word == "-") {
            return true;
        }
        previous = word;
        let climbs = Path::new(word)
            .components()
            .any(|part| part == Component::ParentDir);
        if climbs && matches!(before, '$' | '}' | ')' | '`') {
            return true;
        }
        let mut path = match word.strip_prefix('~') {
            Some(below) if below.is_empty() || below.starts_with('/') => {
                Path::new(home).join(below.trim_start_matches('/'))
            }
            _ => directory.join(word),
        };
        // A pattern, an expansion or a blank in quotes goes on with the name.
        let goes_on = |c: char| "*?[{$\\".contains(c) || (c == ' ' && quote.is_some());
        if !word.ends_with('/') && next.is_some_and(goes_on) {
            path.pop();
        }
        let elsewhere = |path: &Path| {
            (path.starts_with(inside) && !path.starts_with(root))
                || (inside.starts_with(path) && path.parent().is_some())
        };
        if elsewhere(&resolved(&lexical(&path)))
            || (climbs && std::fs::canonicalize(&path).is_ok_and(|path| elsewhere(&path)))
        {
            return true;
        }
        before = ' ';
    }
    false
}

/// The quote open after `text`, when `open` was open before it. Each line is
/// read on its own, so an apostrophe in a note does not reach past it.
fn quote_after(open: Option<char>, text: &str) -> Option<char> {
    text.chars().fold(open, |open, c| match (open, c) {
        (_, '\n') => None,
        (None, '"' | '\'') => Some(c),
        (Some(quote), _) if quote == c => None,
        _ => open,
    })
}

/// `path` with each `..` taken from the text.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            part => out.push(part),
        }
    }
    out
}

/// `path` with the links of its existing part followed.
fn resolved(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|existing| {
            let real = std::fs::canonicalize(existing).ok()?;
            Some(real.join(path.strip_prefix(existing).ok()?))
        })
        .unwrap_or_else(|| path.to_path_buf())
}

#[cfg(test)]
#[cfg(unix)]
#[path = "nested_project_tests.rs"]
mod tests;
