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
/// leading `cd` names and the search names nothing outside it. The `cd` is
/// spelled in full, only `&&` and `|` lead from it to the search, so nothing
/// runs unless it worked, and nothing else in the command moves the shell.
/// `None` in every other case: the search is then held against the folder the
/// command starts in as well.
pub(super) fn folder(
    model: &CanonicalCommandV1,
    index: usize,
    session: &Path,
    home: Option<&str>,
) -> Option<PathBuf> {
    let search = model.segments.get(index).filter(|_| index > 0)?;
    let rg = match search.executable.as_deref()? {
        "rg" => true,
        "grep" | "egrep" | "fgrep" if recursive_grep(&search.arguments) => false,
        _ => return None,
    };
    if opens_more_than_it_names(&search.arguments) {
        return None;
    }
    let (target, next) = leading_cd(&model.normalized_text, home.unwrap_or_default())?;
    if !next.starts_with("&&") || moves_again(model, next) {
        return None;
    }
    let joined = (0..index).all(|left| {
        separator_between(model, left, left + 1)
            .is_some_and(|separator| matches!(separator.trim(), "&&" | "|"))
    });
    if !joined {
        return None;
    }
    let target = session.join(target).canonicalize().ok()?;
    let inside = |word: &&String| {
        target
            .join(word.as_str())
            .canonicalize()
            .is_ok_and(|path| path.starts_with(&target))
    };
    let all_inside = search_operands(&search.arguments, rg).iter().all(inside);
    (target.is_dir() && all_inside).then_some(target)
}

/// Whether the search follows links it meets (`grep -R`, `rg -L`), which may
/// lead back out of the folder, or reads its patterns from a file. A letter
/// that means something else to the other program only keeps the wider scan.
fn opens_more_than_it_names(arguments: &[String]) -> bool {
    arguments.iter().any(|word| {
        if let Some(long) = word.strip_prefix("--") {
            return long.starts_with("de")
                || long.starts_with("fo")
                || long.split('=').next() == Some("file");
        }
        word.starts_with('-') && word.contains(['R', 'L', 'f'])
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
