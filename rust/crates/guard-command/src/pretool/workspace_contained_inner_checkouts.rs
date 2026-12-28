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

use super::super::super::contained_wrapper::checkout_marker;
use super::ignore_probe::{lists, IgnoreProbe};
use std::io::Read;
use std::path::{Path, PathBuf};

/// How far below the removed folder a checkout is looked for, and how many
/// entries the search reads. A tree that is larger keeps the answer the outer
/// Git gave: `node_modules` is removed every day.
const DEPTH: usize = 4;
const ENTRIES: usize = 16_384;
/// How many checkouts are asked. More of them is a dependency folder.
const CHECKOUTS: usize = 12;
/// How much of the record of the last fetch is read.
const FETCHED: usize = 256;
const FETCHED_BYTES: u64 = 64 * 1024;

/// Whether removing `path`, which lies below `root`, takes work that a
/// checkout other than the one at `root` holds.
pub(in super::super) fn lose_work(path: &Path, root: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    let owner = path
        .ancestors()
        .skip(1)
        .take_while(|folder| *folder != root)
        .find(|folder| checkout_marker(folder));
    if owner.is_some_and(|owner| !ignored_by(owner, path, ignore)) {
        return true;
    }
    below(path)
        .iter()
        .any(|checkout| holds_work(checkout, path, ignore))
}

/// Whether removing `relative` from the project at `root` takes only what its
/// Git ignores, and no work of a checkout inside it.
pub(in super::super) fn spare(relative: &str, root: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    ignore.ignores(relative) && !lose_work(&root.join(relative), root, ignore)
}

/// Whether the checkout at `owner` tracks nothing in `path` and ignores what
/// is there. A cache that ignores itself is not reported as ignored; Git just
/// lists nothing in it.
fn ignored_by(owner: &Path, path: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    let Some(name) = path.strip_prefix(owner).ok().and_then(Path::to_str) else {
        return false;
    };
    // Git lists nothing of its own folder either.
    if Path::new(name).iter().any(|part| part == ".git") {
        return false;
    }
    let either_case = format!(":(literal,icase){name}");
    let literal = format!(":(literal){name}");
    let others = ["ls-files", "--others", "--exclude-standard", "--", &literal];
    ask(owner, &["ls-files", "-z", "--", &either_case], ignore)
        .is_some_and(|listed| !lists(&listed, owner, name))
        && (ask(owner, &["check-ignore", "--", name], ignore).is_some()
            || ask(owner, &others, ignore).is_some_and(|visible| visible.is_empty()))
}

/// The checkouts at and below `folder`, also one inside another, without
/// following a link: a removal takes the link alone.
fn below(folder: &Path) -> Vec<PathBuf> {
    if folder.is_symlink() {
        return Vec::new();
    }
    let mut found: Vec<PathBuf> = checkout_marker(folder)
        .then(|| folder.to_path_buf())
        .into_iter()
        .collect();
    let (mut level, mut read) = (vec![folder.to_path_buf()], 0);
    for _ in 0..DEPTH {
        let mut next = Vec::new();
        for folder in level {
            let Ok(entries) = std::fs::read_dir(&folder) else {
                continue;
            };
            for entry in entries.flatten() {
                read += 1;
                if read > ENTRIES || found.len() == CHECKOUTS {
                    return found;
                }
                let folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
                if folder && entry.file_name() != ".git" {
                    let folder = entry.path();
                    if checkout_marker(&folder) {
                        found.push(folder.clone());
                    }
                    next.push(folder);
                }
            }
        }
        level = next;
    }
    found
}

/// What Git keeps in its folder while an operation waits to be continued.
const PAUSED: [&str; 7] = [
    "BISECT_LOG",
    "CHERRY_PICK_HEAD",
    "MERGE_HEAD",
    "REVERT_HEAD",
    "rebase-apply",
    "rebase-merge",
    "sequencer",
];

/// Whether removing `removed` takes changes, a stash, a paused operation or a
/// commit that nothing outside it holds. A question the checkout's Git does
/// not answer counts as work.
fn holds_work(checkout: &Path, removed: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    commits_elsewhere(checkout, removed, ignore) != Some(true)
}

fn commits_elsewhere(
    checkout: &Path,
    removed: &Path,
    ignore: &mut IgnoreProbe<'_>,
) -> Option<bool> {
    let folders = ask(
        checkout,
        &["rev-parse", "--absolute-git-dir", "--git-common-dir"],
        ignore,
    )?;
    let folders = String::from_utf8(folders).ok()?;
    let (own, common) = folders.trim_end().split_once('\n')?;
    let own = std::fs::canonicalize(own.trim_end()).ok()?;
    let common = std::fs::canonicalize(checkout.join(common)).ok()?;
    // Git passes over a `.git` folder it cannot read and answers for the
    // checkout around it.
    let marker = checkout.join(".git");
    if marker.is_dir() && std::fs::canonicalize(marker).ok()? != own {
        return None;
    }
    if PAUSED.iter().any(|name| own.join(name).exists()) || changed(checkout, ignore)? {
        return Some(false);
    }
    // Tags and fetched commits came from somewhere else, unless the checkout
    // has no remote: then its tags are its own.
    let fetched = fetched(&own);
    let mut kept = vec!["--not", "--remotes"];
    kept.extend(fetched.iter().map(String::as_str));
    // A linked worktree or a submodule keeps its branches and stash in a
    // repository that may well stay.
    let removed = std::fs::canonicalize(removed).ok()?;
    if common.starts_with(removed) {
        if !ask(
            checkout,
            &["for-each-ref", "--count=1", "refs/stash"],
            ignore,
        )?
        .is_empty()
            || unkept(checkout, &["--branches"], &kept, ignore)?
        {
            return Some(false);
        }
        if !ask(checkout, &["remote"], ignore)?.is_empty() {
            kept.push("--tags");
        }
        // A reset leaves commits that only the log of a branch still names,
        // and a ref can lie outside the branches.
        if unkept(checkout, &["--all", "--reflog"], &kept, ignore)? {
            return Some(false);
        }
    } else {
        kept.extend(["--branches", "--tags"]);
    }
    let detached = ask(checkout, &["symbolic-ref", "--quiet", "HEAD"], ignore).is_none();
    Some(!(detached && unkept(checkout, &["HEAD"], &kept, ignore)?))
}

/// Whether a commit of `from` is on none of the revisions in `kept`.
fn unkept(
    checkout: &Path,
    from: &[&str],
    kept: &[&str],
    ignore: &mut IgnoreProbe<'_>,
) -> Option<bool> {
    let mut query = vec!["rev-list", "--ignore-missing", "--max-count=1"];
    query.extend(from);
    query.extend(kept);
    ask(checkout, &query, ignore).map(|commit| !commit.is_empty())
}

/// Whether a file differs from what the checkout last committed.
fn changed(checkout: &Path, ignore: &mut IgnoreProbe<'_>) -> Option<bool> {
    // Git would run its own status in a submodule, whose settings nothing has
    // read; the search finds a submodule too and asks it here. Without its
    // filter a rewritten large file counts as changed, and nothing starts.
    let status = [
        "--no-optional-locks",
        "-c",
        "filter.lfs.clean=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "filter.lfs.required=false",
        "status",
        "--porcelain",
        "--untracked-files=normal",
        "--ignore-submodules=dirty",
    ];
    if !ask(checkout, &status, ignore)?.is_empty() {
        return Some(true);
    }
    // Status does not look at a file the index marks as assumed unchanged
    // (a small letter) or left out of the worktree (`S`).
    let marks = ask(checkout, &["ls-files", "-v", "-z"], ignore)?;
    Some(marks.split(|byte| *byte == 0).any(|entry| {
        let Some((mark, name)) = entry.split_first() else {
            return false;
        };
        (mark.is_ascii_lowercase() || *mark == b'S')
            && std::str::from_utf8(name)
                .is_ok_and(|name| checkout.join(&name[1..]).symlink_metadata().is_ok())
    }))
}

/// The commits the last fetch brought in.
fn fetched(git: &Path) -> Vec<String> {
    let mut text = String::new();
    if let Ok(file) = std::fs::File::open(git.join("FETCH_HEAD")) {
        // What is past the limit, or not text, is not counted as fetched.
        let _ = file.take(FETCHED_BYTES).read_to_string(&mut text);
    }
    text.lines()
        .filter_map(|line| line.split('\t').next())
        .filter(|id| matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .take(FETCHED)
        .map(str::to_owned)
        .collect()
}

fn ask(checkout: &Path, query: &[&str], ignore: &mut IgnoreProbe<'_>) -> Option<Vec<u8>> {
    ignore.checkout_output(checkout, query)
}

#[cfg(test)]
#[path = "workspace_contained_inner_checkouts_tests.rs"]
mod tests;
