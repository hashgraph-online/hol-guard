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

use super::ignore_probe::{lists, IgnoreProbe};
use std::io::Read;
use std::path::{Path, PathBuf};

/// How far below the removed folder a checkout is looked for, and how many
/// entries the search reads. An exhausted or incomplete walk cannot prove
/// that the outer Git's answer covers the removed tree.
const DEPTH: usize = 4;
const ENTRIES: usize = 16_384;
/// How many checkouts are asked. More cannot be verified within this walk.
const CHECKOUTS: usize = 12;
/// How much of the record of the last fetch is read.
const FETCHED: usize = 256;
const FETCHED_BYTES: u64 = 64 * 1024;

/// Whether removing `path`, which lies below `root`, takes work that a
/// checkout other than the one at `root` holds.
pub(in super::super) fn lose_work(path: &Path, root: &Path, ignore: &mut IgnoreProbe<'_>) -> bool {
    if !path.starts_with(root) {
        return true;
    }
    let Ok(checkouts) = below(path) else {
        // A partial inventory cannot authorize the outer ignored-path result.
        return true;
    };
    let mut owner = None;
    for folder in path
        .ancestors()
        .skip(1)
        .take_while(|folder| *folder != root)
    {
        let Ok(metadata) = folder.symlink_metadata() else {
            return true;
        };
        if !index_parent_is_directory(&metadata) {
            return true;
        }
        match checked_marker(folder) {
            Ok(true) if owner.is_none() => owner = Some(folder),
            Ok(_) => {}
            Err(_) => return true,
        }
    }
    if owner.is_some_and(|owner| !ignored_by(owner, path, ignore)) {
        return true;
    }
    checkouts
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

/// A traversal that could not enumerate the entire bounded tree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Incomplete {
    Metadata,
    ReadDirectory,
    DepthLimit,
    EntryLimit,
    CheckoutLimit,
}

fn checked_marker(folder: &Path) -> Result<bool, Incomplete> {
    match folder.join(".git").symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Incomplete::Metadata),
    }
}

fn record_checkout(
    found: &mut Vec<PathBuf>,
    folder: &Path,
    limit: usize,
) -> Result<(), Incomplete> {
    if found.iter().any(|entry| entry == folder) {
        return Ok(());
    }
    if found.len() >= limit {
        return Err(Incomplete::CheckoutLimit);
    }
    found.push(folder.to_path_buf());
    Ok(())
}

/// The checkouts at and below `folder`, also one inside another, without
/// following a link: a removal takes the link alone. A partial traversal
/// is never returned as though it were a complete checkout list.
fn below(folder: &Path) -> Result<Vec<PathBuf>, Incomplete> {
    below_with_limits(folder, DEPTH, ENTRIES, CHECKOUTS)
}

fn below_with_limits(
    folder: &Path,
    depth_limit: usize,
    entry_limit: usize,
    checkout_limit: usize,
) -> Result<Vec<PathBuf>, Incomplete> {
    let metadata = folder
        .symlink_metadata()
        .map_err(|_| Incomplete::Metadata)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Ok(Vec::new());
    }
    if !index_parent_is_directory(&metadata) {
        return Err(Incomplete::Metadata);
    }
    let mut found = Vec::new();
    let (mut level, mut read) = (vec![folder.to_path_buf()], 0);
    // At the depth boundary inspect the directory itself and its entries:
    // leaf-only output is complete; another directory would exceed the bound.
    for depth in 0..=depth_limit {
        let mut next = Vec::new();
        for folder in level {
            let metadata = folder
                .symlink_metadata()
                .map_err(|_| Incomplete::Metadata)?;
            if !index_parent_is_directory(&metadata) {
                return Err(Incomplete::Metadata);
            }
            if checked_marker(&folder)? {
                record_checkout(&mut found, &folder, checkout_limit)?;
            }
            let entries = std::fs::read_dir(&folder).map_err(|_| Incomplete::ReadDirectory)?;
            for entry in entries {
                let entry = entry.map_err(|_| Incomplete::ReadDirectory)?;
                if read >= entry_limit {
                    return Err(Incomplete::EntryLimit);
                }
                read += 1;
                if entry.file_name() == ".git" {
                    // Also notice a marker that appeared after the metadata check.
                    record_checkout(&mut found, &folder, checkout_limit)?;
                    continue;
                }
                let metadata = entry
                    .path()
                    .symlink_metadata()
                    .map_err(|_| Incomplete::Metadata)?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    continue;
                }
                if !index_parent_is_directory(&metadata) {
                    return Err(Incomplete::Metadata);
                }
                if depth == depth_limit {
                    return Err(Incomplete::DepthLimit);
                }
                next.push(entry.path());
            }
        }
        if next.is_empty() {
            return Ok(found);
        }
        level = next;
    }
    Err(Incomplete::DepthLimit)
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
    // What a fetch or the clone brought in came from somewhere else. A tag
    // says nothing about that: one made here looks like one that was fetched.
    let mut fetched = fetched(&own);
    fetched.extend(cloned(&own));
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
    Some(marked_work(&marks, |name| {
        index_path_metadata(checkout, name)
    }))
}

/// A malformed hidden index entry cannot prove that the worktree is empty.
/// Preserve the sparse-checkout omission only when the path is known absent.
fn marked_work(marks: &[u8], mut inspect: impl FnMut(&Path) -> std::io::Result<()>) -> bool {
    if marks.is_empty() {
        return false;
    }
    let Some(marks) = marks.strip_suffix(b"\0") else {
        return true;
    };
    if marks.split(|byte| *byte == 0).any(|entry| entry.is_empty()) {
        return true;
    }
    marks.split(|byte| *byte == 0).any(|entry| {
        let Some((&mark, name)) = entry.split_first() else {
            return true;
        };
        let Some(name) = name.strip_prefix(b" ") else {
            return true;
        };
        if !mark.is_ascii_alphabetic() || name.is_empty() {
            return true;
        }
        if !mark.is_ascii_lowercase() && mark != b'S' {
            return false;
        }
        let Ok(name) = std::str::from_utf8(name) else {
            return true;
        };
        let relative = Path::new(name);
        if name.split('/').any(|part| matches!(part, "" | "." | ".."))
            || !relative
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
            || (cfg!(windows) && name.contains('\\'))
        {
            return true;
        }
        if mark != b'S' {
            return true;
        }
        match inspect(relative) {
            Ok(()) => true,
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    })
}

/// Do not follow an index-hidden path through a symlink or reparse directory.
/// A missing component is an omission; other errors are not an absence proof.
fn index_path_metadata(checkout: &Path, relative: &Path) -> std::io::Result<()> {
    let base = checkout
        .symlink_metadata()
        .map_err(|_| std::io::Error::other("unproven index checkout"))?;
    if !index_parent_is_directory(&base) {
        return Err(std::io::Error::other("unproven index checkout"));
    }
    let mut path = checkout.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(part) = components.next() {
        let std::path::Component::Normal(name) = part else {
            return Err(std::io::Error::other("invalid index path"));
        };
        path.push(name);
        let metadata = path.symlink_metadata()?;
        if components.peek().is_some() && !index_parent_is_directory(&metadata) {
            return Err(std::io::Error::other("unproven index parent"));
        }
    }
    Ok(())
}

fn index_parent_is_directory(metadata: &std::fs::Metadata) -> bool {
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT includes junctions.
        if metadata.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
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
        .filter(|id| object_id(id))
        .take(FETCHED)
        .map(str::to_owned)
        .collect()
}

/// The commit a clone started from, as the first line of the log says. A clone
/// of one release has no remote branch that names it.
fn cloned(git: &Path) -> Option<String> {
    let mut text = Vec::new();
    std::fs::File::open(git.join("logs/HEAD"))
        .ok()?
        .take(FETCHED_BYTES)
        .read_to_end(&mut text)
        .ok()?;
    let line = text.split(|byte| *byte == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let (entry, message) = line.split_once('\t')?;
    let mut ids = entry.split(' ');
    let (before, id) = (ids.next()?, ids.next()?);
    (message.starts_with("clone: from ") && before.bytes().all(|b| b == b'0') && object_id(id))
        .then(|| id.to_owned())
}

fn object_id(id: &str) -> bool {
    matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn ask(checkout: &Path, query: &[&str], ignore: &mut IgnoreProbe<'_>) -> Option<Vec<u8>> {
    ignore.checkout_output(checkout, query)
}

#[cfg(test)]
#[path = "workspace_contained_inner_checkouts_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "workspace_contained_hidden_index_tests.rs"]
mod hidden_index_tests;

#[cfg(test)]
#[path = "workspace_contained_inventory_limits_tests.rs"]
mod inventory_limits_tests;
