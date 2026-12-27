//! Checkouts inside a folder the project's Git ignores.
//!
//! The outer Git answers for its own files only. It calls everything below an
//! ignored folder ignored, also a checkout someone works in there, whose edits
//! and local commits a removal of that folder takes along. So the removal is
//! asked about each checkout it reaches.
//!
//! Package managers keep clean clones in build folders (`.build/checkouts`,
//! `.terraform/modules`, `_deps`). Those hold nothing that a fetch does not
//! bring back, so only a checkout with work of its own counts.

use super::ignore_probe::IgnoreProbe;
use std::path::{Path, PathBuf};

/// How far below the removed folder a checkout is looked for, and how many
/// entries the search reads. A tree that is larger keeps the answer the outer
/// Git gave: `node_modules` is removed every day.
const DEPTH: usize = 4;
const ENTRIES: usize = 4096;
/// How many checkouts are asked. More of them is a dependency folder.
const CHECKOUTS: usize = 12;

/// Whether removing `path`, which lies below `root`, takes work that a
/// checkout other than the one at `root` holds.
pub(super) fn lose_work(path: &Path, root: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    let owner = path
        .ancestors()
        .skip(1)
        .take_while(|folder| *folder != root)
        .find(|folder| marked(folder));
    if owner.is_some_and(|owner| !ignored_by(owner, path, ignore)) {
        return true;
    }
    below(path)
        .iter()
        .any(|checkout| holds_work(checkout, ignore))
}

fn marked(folder: &Path) -> bool {
    std::fs::symlink_metadata(folder.join(".git")).is_ok()
}

/// Whether the checkout at `owner` ignores `path` and tracks nothing in it.
fn ignored_by(owner: &Path, path: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    let Some(name) = path.strip_prefix(owner).ok().and_then(Path::to_str) else {
        return false;
    };
    let literal = format!(":(literal){name}");
    ask(owner, &["check-ignore", "--", name], ignore).is_some()
        && ask(owner, &["ls-files", "--", &literal], ignore).is_some_and(|kept| kept.is_empty())
}

/// The checkouts at and below `folder`, also one inside another, without
/// following a link.
fn below(folder: &Path) -> Vec<PathBuf> {
    let (mut found, mut level, mut read) = (Vec::new(), vec![folder.to_path_buf()], 0);
    for _ in 0..=DEPTH {
        let mut next = Vec::new();
        for folder in level {
            if marked(&folder) {
                found.push(folder.clone());
                if found.len() == CHECKOUTS {
                    return found;
                }
            }
            let Ok(entries) = std::fs::read_dir(&folder) else {
                continue;
            };
            for entry in entries.flatten() {
                read += 1;
                if read > ENTRIES {
                    return found;
                }
                let folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
                if folder && entry.file_name() != ".git" {
                    next.push(entry.path());
                }
            }
        }
        level = next;
    }
    found
}

/// Whether the checkout has changes, a stash, or a commit that no remote, tag
/// or last fetch holds. A question its Git does not answer counts as work.
fn holds_work(checkout: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    // Git would run its own status in a submodule, whose settings nothing has
    // read. The search finds a submodule too and asks it here.
    let status = [
        "--no-optional-locks",
        "status",
        "--porcelain",
        "--untracked-files=normal",
        "--ignore-submodules=dirty",
    ];
    if ask(checkout, &status, ignore).is_none_or(|changes| !changes.is_empty()) {
        return true;
    }
    let mut known = |name: &'static str| {
        let verify = ["rev-parse", "--quiet", "--verify", name];
        ask(checkout, &verify, ignore).is_some()
    };
    let mut commits = vec!["rev-list", "--max-count=1"];
    if known("HEAD") {
        commits.push("HEAD");
    }
    let fetched = known("FETCH_HEAD");
    // The `.git` file of a linked worktree or submodule names the repository
    // that keeps its branches and stash, so only a commit on no branch is lost.
    if checkout.join(".git").is_dir() {
        let stash = ["for-each-ref", "--count=1", "refs/stash"];
        if ask(checkout, &stash, ignore).is_none_or(|stash| !stash.is_empty()) {
            return true;
        }
        commits.extend(["--branches", "--not"]);
    } else if commits.len() > 2 {
        commits.extend(["--not", "--branches"]);
    } else {
        return false;
    }
    commits.extend(["--remotes", "--tags"]);
    if fetched {
        commits.push("FETCH_HEAD");
    }
    ask(checkout, &commits, ignore).is_none_or(|commit| !commit.is_empty())
}

fn ask(checkout: &Path, query: &[&str], ignore: &mut IgnoreProbe<'_>) -> Option<Vec<u8>> {
    let query: Vec<String> = query.iter().map(|word| (*word).to_owned()).collect();
    ignore.nested_output(checkout, &query)
}

#[cfg(test)]
#[path = "workspace_contained_inner_checkouts_tests.rs"]
mod tests;
