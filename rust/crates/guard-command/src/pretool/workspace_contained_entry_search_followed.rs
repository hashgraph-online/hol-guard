//! The folder a search runs in after the `cd` that starts its command.
//!
//! `cd ../other && grep -r KEY .` reads nothing in the folder the command
//! starts in, so that folder says nothing about the search. A large one could
//! still hold it up: the scan for a credential's other names gave up there and
//! the search went to review.

use crate::pretool::contained_wrapper_plan::leading_cd;
use crate::pretool::worktree_add::separator_between;
use crate::CanonicalCommandV1;
use std::path::{Path, PathBuf};

use super::{recursive_grep, search_operands};

/// Words that can move the shell again, or run text this does not read.
const MOVES: &[&str] = &[
    "cd", "chdir", "pushd", "popd", "eval", "source", "alias", "trap", "cdpath",
];

/// The folder the search at `index` runs in, when that is surely the one the
/// leading `cd` names and the search names nothing outside it. The `cd` names
/// its target from the root or the home, so neither `CDPATH` nor the folder
/// it starts in changes where it leads. Only `&&` and `|` lead from it to the
/// search, so nothing runs unless it worked, and nothing else in the command
/// moves the shell.
/// `None` in every other case: the search is then held against the folder the
/// command starts in as well.
pub(super) fn folder(
    model: &CanonicalCommandV1,
    index: usize,
    home: Option<&str>,
) -> Option<PathBuf> {
    let search = model.segments.get(index).filter(|_| index > 0)?;
    let rg = match search.executable.as_deref()? {
        "rg" => true,
        "grep" | "egrep" | "fgrep" if recursive_grep(&search.arguments) => false,
        _ => return None,
    };
    if may_open_more(&search.arguments, rg) {
        return None;
    }
    let (target, next) = leading_cd(&model.normalized_text, home.unwrap_or_default())?;
    if !target.is_absolute() || !next.starts_with("&&") || moves_again(model, next) {
        return None;
    }
    let joined = (0..index).all(|left| {
        separator_between(model, left, left + 1)
            .is_some_and(|separator| matches!(separator.trim(), "&&" | "|"))
    });
    if !joined {
        return None;
    }
    let target = target.canonicalize().ok()?;
    let all_inside = search_operands(&search.arguments, rg)
        .iter()
        .all(|word| walked_inside(&target, word));
    (target.is_dir() && all_inside).then_some(target)
}

/// Whether `word` names one folder inside `target`, which the scan walks, or
/// a file there with no other name. A file with one is not walked, and a
/// wildcard may name more than the entry spelled like it.
fn walked_inside(target: &Path, word: &str) -> bool {
    if word.contains(['*', '?', '[', '{', '~', '$', '`', '\\']) {
        return false;
    }
    let Ok(path) = target.join(word).canonicalize() else {
        return false;
    };
    path.starts_with(target) && (path.is_dir() || has_one_name(&path))
}

#[cfg(unix)]
fn has_one_name(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    path.metadata()
        .is_ok_and(|file| file.is_file() && file.nlink() == 1)
}

#[cfg(not(unix))]
fn has_one_name(_path: &Path) -> bool {
    false
}

/// Long options that neither follow links nor read patterns from a file. Any
/// other one, a shortened spelling included, keeps the wider scan: `grep`
/// takes `--rege=KEY` for the pattern, so the next word is a path.
const PLAIN_LONG: &[&str] = &[
    "after-context",
    "before-context",
    "color",
    "column",
    "context",
    "count",
    "exclude",
    "exclude-dir",
    "extended-regexp",
    "files-with-matches",
    "fixed-strings",
    "glob",
    "hidden",
    "ignore-case",
    "include",
    "line-number",
    "max-count",
    "no-heading",
    "only-matching",
    "recursive",
    "regexp",
    "type",
    "word-regexp",
];

/// Whether the search may follow links it meets, which can lead back out of
/// the folder, or read its patterns from a file. `-S` follows links in the
/// `grep` macOS ships, where `-r` and `-R` are one option.
fn may_open_more(arguments: &[String], rg: bool) -> bool {
    let letters: &[char] = if rg {
        &['L', 'f']
    } else {
        &['R', 'S', 'O', 'f']
    };
    arguments.iter().any(|word| match word.strip_prefix("--") {
        Some("") => false,
        Some(long) => !PLAIN_LONG.contains(&long.split('=').next().unwrap_or(long)),
        None => word.starts_with('-') && word.contains(letters),
    })
}

/// Whether anything after the first `cd` could change folders, by name or in
/// a step whose program is not plain text.
fn moves_again(model: &CanonicalCommandV1, rest: &str) -> bool {
    let named = rest
        .split(|letter: char| !(letter.is_alphanumeric() || letter == '_'))
        .any(|word| MOVES.contains(&word.to_ascii_lowercase().as_str()));
    let plain = |name: &str| {
        name != "."
            && !MOVES.contains(&name.to_ascii_lowercase().as_str())
            && name
                .chars()
                .all(|letter| letter.is_alphanumeric() || "_./+-".contains(letter))
    };
    named
        || model
            .segments
            .iter()
            .skip(1)
            .any(|step| !step.executable.as_deref().is_some_and(plain))
}

#[cfg(all(test, unix))]
#[path = "workspace_contained_entry_search_followed_tests.rs"]
mod tests;
