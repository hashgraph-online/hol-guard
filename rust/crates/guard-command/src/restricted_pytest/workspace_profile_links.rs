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
//! the read review would open. ([`hook_scripts`] says which names stay
//! readable for a Git hook.) Without that, a command that builds such a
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
use std::time::Duration;

use regex::RegexSet;

use super::{invalid, protected_patterns};
use crate::contained_stage_clock::{self as clock, Stage};
use crate::restricted_command::RestrictedPytestError;
use crate::restricted_pytest::workspace_fit::Bounds;
use crate::restricted_pytest::git_folders::Found;
use hook_scripts::HookScripts;
use names::credential_named;
use walker::{gone, nested_repository, unfound, walk, Stat};

/// Reason code for a protected file whose other names could not all be found.
pub(super) const LINKED_PROTECTED_REASON_CODE: &str = "workspace_contained_protected_file_linked";
/// Reason code for a workspace too large to search.
pub(in crate::restricted_pytest) const LINK_CHECK_BUDGET_REASON_CODE: &str =
    "workspace_contained_link_check_budget";
/// The most directory entries one root's search reads.
const MAX_ENTRIES: usize = 600_000;
/// The longest one root's search may take. The entry count bounds the size
/// of a tree; this only stops a search the host has slowed too far, and it
/// runs when the command starts, not while the hook decides. A repository with
/// a few hundred thousand entries on a busy machine needs several seconds.
const MAX_WALK: Duration = Duration::from_secs(8);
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

pub(in crate::restricted_pytest) const BOUNDS: Bounds = Bounds {
    entries: MAX_ENTRIES,
    time: MAX_WALK,
};

/// The other names, under `roots`, of every protected file there that has
/// more than one link. The box withholds them as it withholds the protected
/// names. An error when a name cannot be found or a search runs out of bounds.
pub(in crate::restricted_pytest) fn linked_protected_aliases(
    roots: &[&Path],
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    linked_protected_aliases_within(roots, BOUNDS)
}

/// [`linked_protected_aliases`] within `bounds`.
pub(in crate::restricted_pytest) fn linked_protected_aliases_within(
    roots: &[&Path],
    bounds: Bounds,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let names = protected_names_within(roots, bounds, &mut Found::default())?;
    Ok([names.closed, names.unwritable].concat())
}


/// The names a box withholds.
#[derive(Default)]
pub(in crate::restricted_pytest) struct Withheld {
    /// Neither read nor written.
    pub(in crate::restricted_pytest) closed: Vec<PathBuf>,
    /// Read, so a gating hook can run, and never written.
    pub(in crate::restricted_pytest) unwritable: Vec<PathBuf>,
}

/// [`linked_protected_aliases`], also naming every repository below `roots`.
pub(super) fn protected_names(
    roots: &[&Path],
    found: &mut Found,
) -> Result<Withheld, RestrictedPytestError> {
    protected_names_within(roots, BOUNDS, found)
}

fn protected_names_within(
    roots: &[&Path],
    bounds: Bounds,
    found: &mut Found,
) -> Result<Withheld, RestrictedPytestError> {
    let _timer = clock::start(Stage::ProtectedNames);
    let mut patterns = protected_patterns(Path::new(PLACEHOLDER_ROOT))?;
    // Git configuration and hooks are write-protected, and a second name
    // would let the box rewrite what host Git later runs.
    patterns.push(super::git_exec_pattern(Path::new(PLACEHOLDER_ROOT))?);
    patterns.extend(crate::credential_patterns::patterns());
    let set = RegexSet::new(&patterns).map_err(|_| invalid())?;
    withheld(roots, &set, bounds, true, found)
}

#[cfg(test)]
fn aliases(
    roots: &[&Path],
    set: &RegexSet,
    bounds: Bounds,
) -> Result<Vec<PathBuf>, RestrictedPytestError> {
    let names = withheld(roots, set, bounds, false, &mut Found::default())?;
    Ok([names.closed, names.unwritable].concat())
}

/// The other names of the linked protected files under `roots`, every name of
/// a linked file whose other names are not all inside them, and with
/// `credentials` the credential-named files there no pattern in `set` covers.
fn withheld(
    roots: &[&Path],
    set: &RegexSet,
    bounds: Bounds,
    credentials: bool,
    found: &mut Found,
) -> Result<Withheld, RestrictedPytestError> {
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter_map(|root| std::fs::canonicalize(root).ok())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // First pass: the protected files that have another name, and the file
    // behind each protected symbolic link. A directory that vanishes mid-walk
    // may have been renamed, not deleted, and its new name is then never
    // listed. The walk is repeated once; a tree that is still changing
    // refuses the box.
    //
    // What the first walk learned about protected files is kept for the
    // second. A protected name may be removed between them while its second
    // name stays, and only the first walk then knows what that name leads to.
    let mut linked: BTreeMap<FileId, u64> = BTreeMap::new();
    // Files outside the roots, reached through a protected link, whose other
    // names may sit inside them. Their names outside cannot all be counted.
    let mut outside: BTreeSet<FileId> = BTreeSet::new();
    // Credential-named files no pattern covers, each with the root it is in.
    let mut named: BTreeSet<(PathBuf, &Path)> = BTreeSet::new();
    // Every file a walk saw under a protected or credential name, linked or
    // not, with its link count. One may gain a second name and lose this one
    // before the search ends.
    let mut seen: BTreeMap<PathBuf, BTreeMap<FileId, u64>> = BTreeMap::new();
    let mut hooks = HookScripts::default();
    let mut attempts = 0;
    let mut ordinary = loop {
        // Ordinary files outside package trees: link count and names seen.
        let mut ordinary: BTreeMap<FileId, (u64, BTreeSet<PathBuf>)> = BTreeMap::new();
        // A name whose link count cannot be read, or a protected or
        // credential-named file that vanished before its identity was known,
        // may have other names the search would pass over, so it refuses the
        // box. A second walk cannot clear that.
        let mut unreadable = false;
        let mut stable = true;
        for root in &roots {
            // Whether the box withholds `relative` by name: losing sight of
            // such an entry loses a name that must be withheld.
            let sensitive = |relative: &str, package: bool| {
                set.is_match(&format!("{PLACEHOLDER_ROOT}/{relative}"))
                    || (credentials
                        && credential_named(
                            root,
                            if package {
                                relative.rsplit('/').next().unwrap_or(relative)
                            } else {
                                relative
                            },
                        ))
            };
            stable = walk(root, bounds, &sensitive, |path, relative, entry| {
                found.nested.extend(nested_repository(path, relative));
                found.visit(path, relative);
                let protected = set.is_match(&format!("{PLACEHOLDER_ROOT}/{relative}"));
                hooks.note(root, path, relative, protected);
                if !protected {
                    // In a package tree only the file's own name is screened:
                    // a package named for a secrets service holds its code,
                    // not stored secrets, and hiding its manifest would break
                    // every import of it.
                    let screened = if entry.package {
                        relative.rsplit('/').next().unwrap_or(relative)
                    } else {
                        relative
                    };
                    let in_git = relative
                        .split('/')
                        .any(|part| part.eq_ignore_ascii_case(".git"));
                    if credentials && !entry.link && !in_git && credential_named(root, screened) {
                        named.insert((path.to_path_buf(), root.as_path()));
                        // One that vanished before its identity was known may
                        // have left a second name behind.
                        match (entry.metadata)() {
                            Stat::File(metadata) => keep_seen(&mut seen, path, &metadata),
                            Stat::Gone | Stat::Unreadable => unreadable = true,
                        }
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
                        // An ordinary file removed since it was listed has no
                        // other name to withhold.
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
                    if let Some(metadata) = resolved.filter(std::fs::Metadata::is_file) {
                        if !inside && metadata.nlink() == 1 {
                            keep_seen(&mut seen, path, &metadata);
                            return;
                        }
                        let id = (metadata.dev(), metadata.ino());
                        keep_count(&mut linked, id, metadata.nlink());
                        if !inside {
                            outside.insert(id);
                        }
                    }
                } else {
                    match (entry.metadata)() {
                        Stat::File(metadata) => keep_seen(&mut seen, path, &metadata),
                        // A protected file that vanished before its identity
                        // was known may have a second name that survives,
                        // and nothing says which: refuse.
                        Stat::Gone | Stat::Unreadable => unreadable = true,
                    }
                }
            })?;
            if !stable {
                break;
            }
        }
        if unreadable {
            return Err(unfound());
        }
        if stable {
            break ordinary;
        }
        attempts += 1;
        if attempts > 1 {
            return Err(unfound());
        }
    };
    let mut cleared: BTreeSet<PathBuf> = named.iter().map(|(path, _)| path.clone()).collect();
    let named = untracked(named.into_iter().collect())?;
    for name in &named {
        cleared.remove(name);
    }
    // A withheld file is withheld under every name it has, so a hard link
    // with an ordinary name does not hand its bytes to the box. Each name is
    // read once more: a file that has lost it since is looked for under any
    // other, and one that had no other then may simply be gone.
    for (path, files) in seen {
        let now = match std::fs::metadata(&path) {
            Ok(metadata) => Some(((metadata.dev(), metadata.ino()), metadata.nlink())),
            Err(error) if gone(&error) && named.binary_search(&path).is_err() => None,
            Err(_) => return Err(unfound()),
        };
        let clear = cleared.contains(&path);
        if let Some((id, count)) = now.filter(|(_, count)| *count > 1 && !clear) {
            keep_count(&mut linked, id, count);
        }
        for (id, count) in files {
            if now.map(|(id, _)| id) != Some(id) {
                keep_count(&mut linked, id, if count > 1 { count } else { 0 });
            } else if count > 1 && !clear {
                keep_count(&mut linked, id, count);
            }
        }
    }
    // An ordinary file whose names were all seen, none of them protected,
    // needs nothing more.
    ordinary.retain(|id, (count, names)| (names.len() as u64) < *count && !linked.contains_key(id));
    if linked.is_empty() && ordinary.is_empty() {
        return Ok(Withheld {
            closed: named,
            unwritable: Vec::new(),
        });
    }
    // Second pass, only when one was found: every name of those files,
    // package trees included.
    let mut names = every_name(&roots, bounds, |id| {
        linked.contains_key(id) || ordinary.contains_key(id)
    })?;
    let scripts = hooks.scripts(&roots, &found.nested);
    let (mut closed, mut unwritable) = (Vec::new(), Vec::new());
    for (id, count) in &linked {
        let named = names.get(id).map(BTreeSet::len).unwrap_or(0);
        if (named as u64) < *count && !outside.contains(id) {
            return Err(unfound());
        }
        let list = if scripts.contains(id) && !outside.contains(id) {
            &mut unwritable
        } else {
            &mut closed
        };
        list.extend(names.remove(id).unwrap_or_default());
    }
    // The protected names are among them. They are withheld already, so
    // naming them again changes nothing.
    // A rule names each one as text, so a name that is not text refuses.
    let mut all = closed.iter().chain(&unwritable);
    if closed.len() + unwritable.len() > MAX_ALIASES || all.any(|name| name.to_str().is_none()) {
        return Err(unfound());
    }
    // A file with a name outside the roots may be a credential under that
    // name, so every name of it inside them is withheld. On Linux, where the
    // box cannot write through to the other name, a package file that holds
    // what its environment's RECORD lists is read instead.
    let mut records = crate::restricted_pytest::venv_record::VenvRecords::default();
    let mut unaccounted = Vec::new();
    for (id, (count, _)) in &ordinary {
        let seen = names.remove(id).unwrap_or_default();
        // Only a file with a name elsewhere is hashed.
        if (seen.len() as u64) < *count
            && !(cfg!(target_os = "linux")
                && seen.iter().all(|name| records.verifies(name, id.0, id.1)))
        {
            unaccounted.extend(seen);
        }
    }
    // Too many to hide one by one: on Linux an environment's packages are
    // hidden whole, so commands that do not use them still run.
    if cfg!(target_os = "linux") && unaccounted.len() > MAX_UNACCOUNTED {
        unaccounted = crate::restricted_pytest::venv_record::whole_folders(unaccounted);
    }
    if unaccounted.len() > MAX_UNACCOUNTED || unaccounted.iter().any(|n| n.to_str().is_none()) {
        return Err(RestrictedPytestError::new(
            MULTI_LINK_REASON_CODE,
            "HOL Guard did not run this command in its workspace sandbox: the workspace holds \
             more files linked from outside it than the sandbox can withhold by name.",
        ));
    }
    closed.extend(unaccounted);
    closed.extend(named);
    Ok(Withheld { closed, unwritable })
}

/// Every name under `roots` of the files `wanted` picks. The names of a file
/// outside the roots cannot be checked against its link count, so a walk that
/// lost sight of a directory, or met a file it could not identify, is not
/// used: it is repeated once from the start, and then refuses.
fn every_name(
    roots: &[PathBuf],
    bounds: Bounds,
    wanted: impl Fn(&FileId) -> bool,
) -> Result<BTreeMap<FileId, BTreeSet<PathBuf>>, RestrictedPytestError> {
    for _ in 0..2 {
        let mut names: BTreeMap<FileId, BTreeSet<PathBuf>> = BTreeMap::new();
        let (mut stable, mut identified) = (true, true);
        for root in roots {
            stable &= walk(root, bounds, &|_, _| false, |path, _, entry| {
                if entry.link {
                    return;
                }
                match (entry.metadata)() {
                    Stat::File(metadata) => {
                        let id = (metadata.dev(), metadata.ino());
                        if wanted(&id) {
                            names.entry(id).or_default().insert(path.to_path_buf());
                        }
                    }
                    Stat::Gone => {}
                    Stat::Unreadable => identified = false,
                }
            })?;
        }
        if stable && identified {
            return Ok(names);
        }
    }
    Err(unfound())
}

/// Records a linked protected file with the most links any look at it saw, so
/// a name removed between two looks leaves the count short and refuses.
fn keep_count(linked: &mut BTreeMap<FileId, u64>, id: FileId, count: u64) {
    let kept = linked.entry(id).or_insert(count);
    *kept = count.max(*kept);
}

/// Records the file a walk saw under a protected or credential name.
fn keep_seen(
    seen: &mut BTreeMap<PathBuf, BTreeMap<FileId, u64>>,
    path: &Path,
    metadata: &std::fs::Metadata,
) {
    let id = (metadata.dev(), metadata.ino());
    keep_count(
        seen.entry(path.to_path_buf()).or_default(),
        id,
        metadata.nlink(),
    );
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

#[cfg(test)]
#[path = "workspace_profile_links_credential_tests.rs"]
mod credential_tests;
#[path = "workspace_profile_links_hooks.rs"]
mod hook_scripts;
pub(in crate::restricted_pytest) use hook_scripts::alias_ancestors;
#[path = "workspace_profile_links_names.rs"]
mod names;
#[cfg(test)]
#[path = "workspace_profile_links_race.rs"]
mod race;
#[cfg(test)]
#[path = "workspace_profile_links_tests.rs"]
mod tests;
#[path = "workspace_profile_links_walk.rs"]
mod walker;
