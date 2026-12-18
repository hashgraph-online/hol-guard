//! Protected files with a second name.
//!
//! Seatbelt matches the path an operation names, never the file behind it,
//! and the Linux backend hides a credential by mounting over its name. A
//! protected file (`.env`, a key, a harness setting) that also has a hard link
//! under a harmless name, such as `notes/linked.txt`, could be read or
//! rewritten through that name, and every rule that withholds the protected
//! path would miss it. The box cannot create such a link itself, since the
//! macOS profile denies `file-link`, so the only ones it could use already
//! exist when it starts.
//!
//! Before a workspace box is composed, the protected files under its roots
//! are checked. Each one with more than one link has its other names found,
//! and the box withholds those names exactly as it withholds the protected
//! one. A name the search cannot find, because it sits outside the roots or
//! in a tree the search skips, refuses the box, so the command falls back to
//! review instead of running.
//!
//! The search is bounded. A workspace too large to search within the bounds
//! refuses the box as well, so a name is never missed because the search
//! stopped early. Workspaces with no linked protected file, which is nearly
//! all of them, pay only for listing names: a file's link count is read only
//! when its name is protected, and every file is examined only when one is
//! linked.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use regex::RegexSet;

use super::{invalid, protected_patterns};
use crate::restricted_command::RestrictedPytestError;

/// Reason code for a protected file whose other names could not all be found.
pub(super) const LINKED_PROTECTED_REASON_CODE: &str = "workspace_contained_protected_file_linked";
/// Reason code for a workspace too large to search.
pub(super) const LINK_CHECK_BUDGET_REASON_CODE: &str = "workspace_contained_link_check_budget";
/// The most directory entries one root's search reads.
const MAX_ENTRIES: usize = 250_000;
/// The longest one root's search may take.
const MAX_WALK: Duration = Duration::from_millis(1_500);
/// The most other names the box withholds.
const MAX_ALIASES: usize = 64;
/// A stand-in root, so the root-anchored protected patterns compile without
/// carrying the real workspace path into a regular expression.
const PLACEHOLDER_ROOT: &str = "/w";

/// One file, by device and inode.
type FileId = (u64, u64);

/// The bounds one search runs within.
#[derive(Clone, Copy)]
struct Bounds {
    entries: usize,
    time: Duration,
}

const BOUNDS: Bounds = Bounds {
    entries: MAX_ENTRIES,
    time: MAX_WALK,
};

/// The other names, under `roots`, of every protected file there that has
/// more than one link. The box withholds them as it withholds the protected
/// names. An error when a name cannot be found or a search runs out of bounds.
pub(in crate::restricted_pytest) fn linked_protected_aliases(
    roots: &[&Path],
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let mut patterns = protected_patterns(Path::new(PLACEHOLDER_ROOT))?;
    patterns.extend(crate::credential_patterns::patterns());
    let set = RegexSet::new(&patterns).map_err(|_| invalid())?;
    aliases(roots, &set, BOUNDS)
}

fn aliases(
    roots: &[&Path],
    set: &RegexSet,
    bounds: Bounds,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // First pass: the protected files that have another name.
    let mut linked: BTreeMap<FileId, u64> = BTreeMap::new();
    for root in &roots {
        walk(root, bounds, |_, relative, metadata| {
            if set.is_match(&format!("{PLACEHOLDER_ROOT}/{relative}")) {
                if let Some(metadata) = metadata() {
                    if metadata.nlink() > 1 {
                        linked.insert((metadata.dev(), metadata.ino()), metadata.nlink());
                    }
                }
            }
        })?;
    }
    if linked.is_empty() {
        return Ok(Vec::new());
    }
    // Second pass, only when one was found: every name of those files.
    let mut names: BTreeMap<FileId, BTreeSet<PathBuf>> = BTreeMap::new();
    for root in &roots {
        walk(root, bounds, |path, _, metadata| {
            if let Some(metadata) = metadata() {
                let id = (metadata.dev(), metadata.ino());
                if linked.contains_key(&id) {
                    names.entry(id).or_default().insert(path.to_path_buf());
                }
            }
        })?;
    }
    let mut found = Vec::new();
    for (id, count) in &linked {
        let named = names.get(id).map(BTreeSet::len).unwrap_or(0);
        if (named as u64) < *count {
            return Err(unfound());
        }
        found.extend(names.remove(id).unwrap_or_default());
    }
    // The protected names are among them. They are withheld already, so
    // naming them again changes nothing.
    if found.len() > MAX_ALIASES {
        return Err(unfound());
    }
    Ok(found)
}

/// Visit every regular file under `root`, giving its path, its path relative
/// to `root` and a way to read its metadata without following a link.
/// Package trees are not entered: a package store links vendored files on
/// purpose. Nor is `.git/objects`, whose objects a local clone links.
fn walk(
    root: &Path,
    bounds: Bounds,
    mut visit: impl FnMut(&Path, &str, &dyn Fn() -> Option<std::fs::Metadata>),
) -> Result<(), RestrictedPytestError> {
    let started = Instant::now();
    let mut seen = 0usize;
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((directory, relative)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            seen += 1;
            if seen > bounds.entries || started.elapsed() > bounds.time {
                return Err(budget());
            }
            let Ok(entry) = entry else { continue };
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let path = if relative.is_empty() {
                name.to_owned()
            } else {
                format!("{relative}/{name}")
            };
            if kind.is_dir() {
                let skipped =
                    name == "node_modules" || (name == "objects" && relative.ends_with(".git"));
                if !skipped {
                    pending.push((entry.path(), path));
                }
                continue;
            }
            if kind.is_file() {
                let full = entry.path();
                visit(&full, &path, &|| {
                    entry.metadata().ok().filter(|m| m.is_file())
                });
            }
        }
    }
    Ok(())
}

fn unfound() -> RestrictedPytestError {
    RestrictedPytestError::new(
        LINKED_PROTECTED_REASON_CODE,
        "HOL Guard did not run this command in its workspace sandbox: a protected file in the \
         workspace has a second hard-linked name the sandbox could not find.",
    )
}

fn budget() -> RestrictedPytestError {
    RestrictedPytestError::new(
        LINK_CHECK_BUDGET_REASON_CODE,
        "HOL Guard did not run this command in its workspace sandbox: the workspace is too large \
         to check its protected files for hard links.",
    )
}

#[cfg(test)]
#[path = "workspace_profile_links_tests.rs"]
mod tests;
