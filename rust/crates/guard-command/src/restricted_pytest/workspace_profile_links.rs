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
//! A protected name that is a symbolic link counts too: the regular file it
//! resolves to inside the roots is withheld by every one of its names, so the
//! link cannot be read around by naming its target. A target outside the
//! roots is not the box's to read, but its other names inside them are
//! withheld all the same. Symbolic links are never counted as names of a
//! file, since only hard links raise its link count.
//!
//! A file with more than one link is readable in the box only when every one
//! of its names is inside the roots and none of them is protected. An
//! ordinary-named file whose link count is higher than the names the search
//! finds has a name elsewhere, which may be a credential, so every name of it
//! under the roots is withheld.
//!
//! Package trees and a `.git` folder's `objects` are entered too, since a
//! protected name there may have a second name anywhere. Package managers and
//! Git link files there on purpose, so only protected names are examined in
//! them; the rest are read only when they may be another name of a file found
//! elsewhere. Every directory is read completely: one that cannot be listed,
//! or an entry whose kind cannot be read, refuses the box instead of being
//! passed over. A directory or file that another process removes while the
//! search runs is gone, not hidden, so it is passed over: what is no longer
//! there has no name the box could use. The search already races every
//! process on the host, which can add or remove a name the moment it ends, so
//! a vanished entry weakens nothing.
//!
//! The same search finds the files whose names mark them as credential
//! stores, such as `secrets/prod.yaml` or `brand-github-token.txt`, by the
//! rule the read review applies to a name (`credential_named_path`). The box
//! withholds those too, unless the file is a tracked, secret-free document
//! the read review would open. Without that, a command that builds such a
//! path at run time, or reads it from a file list, would get from the box the
//! contents a literal read of the same name is stopped for.
//!
//! The search is bounded. A workspace too large to search within the bounds
//! refuses the box as well, so a name is never missed because the search
//! stopped early. Outside package trees every file's link count is read once;
//! every file, package trees included, is examined again only when one is
//! linked.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use regex::RegexSet;

use super::{invalid, protected_patterns};
use crate::contained_stage_clock::{self as clock, Stage};
use crate::restricted_command::RestrictedPytestError;
use names::credential_named;

/// Reason code for a protected file whose other names could not all be found.
pub(super) const LINKED_PROTECTED_REASON_CODE: &str = "workspace_contained_protected_file_linked";
/// Reason code for a workspace too large to search.
pub(super) const LINK_CHECK_BUDGET_REASON_CODE: &str = "workspace_contained_link_check_budget";
/// The most directory entries one root's search reads.
const MAX_ENTRIES: usize = 250_000;
/// The longest one root's search may take. The entry count bounds the size
/// of a tree; this only stops a search the host has slowed too far, and it
/// runs when the command starts, not while the hook decides.
const MAX_WALK: Duration = Duration::from_secs(5);
/// Reason code for a workspace with more credential-named files than the box
/// withholds by name.
pub(super) const CREDENTIAL_NAMES_REASON_CODE: &str = "workspace_contained_credential_names_budget";
/// The most other names the box withholds.
const MAX_ALIASES: usize = 64;
/// The most credential-named files the box withholds by name.
const MAX_CREDENTIAL_NAMES: usize = 256;
/// Reason code for a workspace with more files linked from outside it than
/// the box withholds by name.
pub(super) const MULTI_LINK_REASON_CODE: &str = "workspace_contained_multi_link_budget";
/// The most names of files linked from outside the roots the box withholds.
const MAX_UNACCOUNTED: usize = 256;
/// A stand-in root, so the root-anchored protected patterns compile without
/// carrying the real workspace path into a regular expression.
const PLACEHOLDER_ROOT: &str = "/w";

/// One file, by device and inode.
type FileId = (u64, u64);

/// What reading one entry's metadata found.
enum Stat {
    /// A regular file.
    File(std::fs::Metadata),
    /// Removed since its directory was listed.
    Gone,
    /// Present, but not readable as a regular file.
    Unreadable,
}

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
    let _timer = clock::start(Stage::ProtectedNames);
    let mut patterns = protected_patterns(Path::new(PLACEHOLDER_ROOT))?;
    // Git configuration and hooks are write-protected, and a second name
    // would let the box rewrite what host Git later runs.
    patterns.push(super::git_exec_pattern(Path::new(PLACEHOLDER_ROOT))?);
    patterns.extend(crate::credential_patterns::patterns());
    let set = RegexSet::new(&patterns).map_err(|_| invalid())?;
    withheld(roots, &set, BOUNDS, true)
}

#[cfg(test)]
fn aliases(
    roots: &[&Path],
    set: &RegexSet,
    bounds: Bounds,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    withheld(roots, set, bounds, false)
}

/// The other names of the linked protected files under `roots`, every name of
/// a linked file whose other names are not all inside them, and with
/// `credentials` the credential-named files there no pattern in `set` covers.
fn withheld(
    roots: &[&Path],
    set: &RegexSet,
    bounds: Bounds,
    credentials: bool,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // First pass: the protected files that have another name, and the file
    // behind each protected symbolic link.
    let mut linked: BTreeMap<FileId, u64> = BTreeMap::new();
    // Files outside the roots, reached through a protected link, whose other
    // names may sit inside them. Their names outside cannot all be counted.
    let mut outside: BTreeSet<FileId> = BTreeSet::new();
    // Ordinary files with more than one link, outside package trees, with
    // their link count and the names seen so far.
    let mut ordinary: BTreeMap<FileId, (u64, BTreeSet<PathBuf>)> = BTreeMap::new();
    // A name whose link count cannot be read may have other names the search
    // would pass over, so it refuses the box.
    let mut unreadable = false;
    // Credential-named files no pattern covers, each with the root it is in.
    let mut named: Vec<(PathBuf, &Path)> = Vec::new();
    for root in &roots {
        walk(root, bounds, |path, relative, entry| {
            if !set.is_match(&format!("{PLACEHOLDER_ROOT}/{relative}")) {
                // In a package tree only the file's own name is screened: a
                // package named for a secrets service holds its code, not
                // stored secrets, and hiding its manifest would break every
                // import of it.
                let screened = if entry.package {
                    relative.rsplit('/').next().unwrap_or(relative)
                } else {
                    relative
                };
                let in_git = relative
                    .split('/')
                    .any(|part| part.eq_ignore_ascii_case(".git"));
                if credentials && !entry.link && !in_git && credential_named(root, screened) {
                    named.push((path.to_path_buf(), root.as_path()));
                }
                // In a package tree only protected names are examined; a
                // store links the rest on purpose, and the second pass
                // still finds them as other names of a file seen here.
                if entry.link || entry.package {
                    return;
                }
                match (entry.metadata)() {
                    Stat::File(metadata) if metadata.nlink() > 1 => {
                        ordinary
                            .entry((metadata.dev(), metadata.ino()))
                            .or_insert_with(|| (metadata.nlink(), BTreeSet::new()))
                            .1
                            .insert(path.to_path_buf());
                    }
                    // A file removed since it was listed has no other name.
                    Stat::File(_) | Stat::Gone => {}
                    Stat::Unreadable => unreadable = true,
                }
                return;
            }
            if entry.link {
                let target = std::fs::canonicalize(path).ok();
                let inside =
                    target.is_some_and(|target| roots.iter().any(|r| target.starts_with(r)));
                let resolved = match std::fs::metadata(path) {
                    Ok(resolved) => Some(resolved),
                    // A link to nothing names no file.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(_) => {
                        unreadable = true;
                        None
                    }
                };
                if let Some(metadata) =
                    resolved.filter(|m| m.is_file() && (inside || m.nlink() > 1))
                {
                    let id = (metadata.dev(), metadata.ino());
                    linked.insert(id, metadata.nlink());
                    if !inside {
                        outside.insert(id);
                    }
                }
            } else {
                match (entry.metadata)() {
                    Stat::File(metadata) if metadata.nlink() > 1 => {
                        linked.insert((metadata.dev(), metadata.ino()), metadata.nlink());
                    }
                    Stat::File(_) | Stat::Gone => {}
                    Stat::Unreadable => unreadable = true,
                }
            }
        })?;
    }
    if unreadable {
        return Err(unfound());
    }
    let named = untracked(named)?;
    // A withheld credential file is withheld under every name it has, so a
    // hard link with an ordinary name does not hand its bytes to the box.
    for name in &named {
        if let Some(metadata) = std::fs::metadata(name).ok().filter(|m| m.nlink() > 1) {
            linked
                .entry((metadata.dev(), metadata.ino()))
                .or_insert(metadata.nlink());
        }
    }
    // An ordinary file whose names were all seen, none of them protected,
    // needs nothing more.
    ordinary.retain(|id, (count, names)| (names.len() as u64) < *count && !linked.contains_key(id));
    if linked.is_empty() && ordinary.is_empty() {
        return Ok(named);
    }
    // Second pass, only when one was found: every name of those files,
    // package trees included.
    let mut names: BTreeMap<FileId, BTreeSet<PathBuf>> = BTreeMap::new();
    for root in &roots {
        walk(root, bounds, |path, _, entry| {
            if entry.link {
                return;
            }
            if let Stat::File(metadata) = (entry.metadata)() {
                let id = (metadata.dev(), metadata.ino());
                if linked.contains_key(&id) || ordinary.contains_key(&id) {
                    names.entry(id).or_default().insert(path.to_path_buf());
                }
            }
        })?;
    }
    let mut found = Vec::new();
    for (id, count) in &linked {
        let named = names.get(id).map(BTreeSet::len).unwrap_or(0);
        if (named as u64) < *count && !outside.contains(id) {
            return Err(unfound());
        }
        found.extend(names.remove(id).unwrap_or_default());
    }
    // The protected names are among them. They are withheld already, so
    // naming them again changes nothing.
    // A rule names each one as text, so a name that is not text refuses.
    if found.len() > MAX_ALIASES || found.iter().any(|name| name.to_str().is_none()) {
        return Err(unfound());
    }
    // A file with a name outside the roots may be a credential under that
    // name, so every name of it inside them is withheld.
    let mut unaccounted = Vec::new();
    for (id, (count, _)) in &ordinary {
        let seen = names.remove(id).unwrap_or_default();
        if (seen.len() as u64) < *count {
            unaccounted.extend(seen);
        }
    }
    if unaccounted.len() > MAX_UNACCOUNTED || unaccounted.iter().any(|n| n.to_str().is_none()) {
        return Err(RestrictedPytestError::new(
            MULTI_LINK_REASON_CODE,
            "HOL Guard did not run this command in its workspace sandbox: the workspace holds \
             more files linked from outside it than the sandbox can withhold by name.",
        ));
    }
    found.extend(unaccounted);
    found.extend(named);
    Ok(found)
}

/// The credential-named files the box withholds: all of `named` but the
/// tracked, secret-free documents the read review opens and the files that
/// still hold the blob their repository committed. The object store under
/// `.git` already gives a command the second kind, so withholding them hides
/// nothing and only breaks `git add -u` or a reader handed `git ls-files`.
/// Too many to name, or a name that is not text, refuses the box, so the
/// command keeps its review.
fn untracked(named: Vec<(PathBuf, &Path)>) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    use crate::pretool::search_scope_tracked::blobs::CommittedBlobs;
    use crate::pretool::search_scope_tracked::names::{document_walk, tracked_document};
    let _walk = document_walk();
    let mut committed = CommittedBlobs::default();
    let kept: Vec<PathBuf> = named
        .into_iter()
        .filter(|(path, root)| !tracked_document(path, root.to_str()))
        .filter(|(path, _)| !committed.unchanged(path))
        .map(|(path, _)| path)
        .collect();
    if kept.len() > MAX_CREDENTIAL_NAMES || kept.iter().any(|name| name.to_str().is_none()) {
        return Err(RestrictedPytestError::new(
            CREDENTIAL_NAMES_REASON_CODE,
            "HOL Guard did not run this command in its workspace sandbox: the workspace holds \
             more credential-named files than the sandbox can withhold by name.",
        ));
    }
    Ok(kept)
}

/// Every directory between a root and each withheld name. Seatbelt matches
/// the path an operation names, so a directory renamed away would carry a
/// withheld name to a path no rule covers. These are pinned against writes.
pub(in crate::restricted_pytest) fn alias_ancestors(
    roots: &[&Path],
    aliases: &[PathBuf],
) -> Vec<PathBuf> {
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect();
    let mut pinned: BTreeSet<PathBuf> = BTreeSet::new();
    for alias in aliases {
        let Some(root) = roots.iter().find(|root| alias.starts_with(root)) else {
            continue;
        };
        pinned.extend(
            alias
                .ancestors()
                .skip(1)
                .take_while(|directory| directory != root && directory.starts_with(root))
                .map(Path::to_path_buf),
        );
    }
    pinned.into_iter().collect()
}

/// One entry the search visits.
struct Entry<'a> {
    /// A symbolic link, never followed.
    link: bool,
    /// Inside a package tree or a `.git` folder's `objects`, where a store
    /// links files on purpose.
    package: bool,
    /// The entry's own metadata, read only when asked for.
    metadata: &'a dyn Fn() -> Stat,
}

/// Visit every regular file and symbolic link under `root`, giving its path,
/// its path relative to `root`, and the entry. Package trees and `.git`
/// folders' `objects` are entered too, with the entry marked, so no name
/// under a root goes unseen. A directory that cannot be listed, or an entry
/// that cannot be read, refuses: the search may not pass over a protected
/// file it could not see. One removed while the search runs is passed over,
/// since nothing is left to see.
fn walk(
    root: &Path,
    bounds: Bounds,
    mut visit: impl FnMut(&Path, &str, Entry<'_>),
) -> Result<(), RestrictedPytestError> {
    let started = Instant::now();
    let mut seen = 0usize;
    let mut pending = vec![(root.to_path_buf(), String::new(), false)];
    while let Some((directory, relative, package)) = pending.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            // Removed after its parent was listed. The root itself must be
            // there: it was resolved before the search began.
            Err(error) if gone(&error) && !relative.is_empty() => continue,
            Err(_) => return Err(unfound()),
        };
        for entry in entries {
            seen += 1;
            if seen > bounds.entries || started.elapsed() > bounds.time {
                return Err(budget());
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if gone(&error) => continue,
                Err(_) => return Err(unfound()),
            };
            let kind = match entry.file_type() {
                Ok(kind) => kind,
                Err(error) if gone(&error) => continue,
                Err(_) => return Err(unfound()),
            };
            // Matched as text; a name that is not text keeps every character
            // it can, and a protected suffix such as `/.env` stays intact.
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = if relative.is_empty() {
                name.clone()
            } else {
                format!("{relative}/{name}")
            };
            if kind.is_dir() {
                let store = name == "node_modules"
                    || (name == "objects" && (relative == ".git" || relative.ends_with("/.git")));
                pending.push((entry.path(), path, package || store));
                continue;
            }
            if kind.is_file() || kind.is_symlink() {
                let full = entry.path();
                let metadata = || match entry.metadata() {
                    Ok(metadata) if metadata.is_file() => Stat::File(metadata),
                    Err(error) if gone(&error) => Stat::Gone,
                    _ => Stat::Unreadable,
                };
                visit(
                    &full,
                    &path,
                    Entry {
                        link: kind.is_symlink(),
                        package,
                        metadata: &metadata,
                    },
                );
            }
        }
    }
    Ok(())
}

/// An entry removed after its directory was listed.
fn gone(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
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
#[path = "workspace_profile_links_credential_tests.rs"]
mod credential_tests;
#[path = "workspace_profile_links_names.rs"]
mod names;
#[cfg(test)]
#[path = "workspace_profile_links_tests.rs"]
mod tests;
