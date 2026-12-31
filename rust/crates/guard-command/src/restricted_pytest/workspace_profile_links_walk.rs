//! The directory walk the hard-link search reads the workspace with, and what
//! it does when another process changes the tree under it.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ahead::{Folder, Folders};
use listing::{Kind, Lister};

use super::{
    Bounds, FileId, LINKED_PROTECTED_REASON_CODE, LINK_CHECK_BUDGET_REASON_CODE,
    LINK_CHECK_SLOW_REASON_CODE,
};
use crate::restricted_command::RestrictedPytestError;
use crate::restricted_pytest::git_folders::Counts;

#[path = "workspace_profile_links_ahead.rs"]
mod ahead;
#[path = "workspace_profile_links_listing.rs"]
mod listing;

/// What reading one entry's metadata found.
pub(super) enum Stat {
    /// A regular file.
    File(std::fs::Metadata),
    /// Removed since its directory was listed.
    Gone,
    /// Present, but not readable as a regular file.
    Unreadable,
}

/// One entry the search visits.
pub(super) struct Entry<'a> {
    /// A symbolic link, never followed.
    pub(super) link: bool,
    /// Inside a package tree or a `.git` folder's `objects`, where a store
    /// links files on purpose.
    pub(super) package: bool,
    /// The identity of a regular file whose folder listing said that it has
    /// no other name. Such a file need not be read to learn that. `None` says
    /// nothing, and only macOS listings ever say more. Asked only when needed,
    /// since each answer looks at the folder once more.
    pub(super) single: &'a dyn Fn() -> Option<FileId>,
    /// The entry's own metadata, read only when asked for.
    pub(super) metadata: &'a dyn Fn() -> Stat,
}

/// Visit every regular file and symbolic link under `root`, giving its path,
/// its path relative to `root`, and the entry. Package trees and `.git`
/// folders' `objects` are entered too, with the entry marked, so no name
/// under a root goes unseen. A directory that cannot be listed, or an entry
/// that cannot be read, refuses: the search may not pass over a protected
/// file it could not see.
///
/// Another process may change the tree while it is read. A file removed
/// after it was listed is passed over, since nothing is left to see, unless
/// `sensitive` says its name is one the box withholds: then a second name of
/// it may survive unseen, and the search refuses. A directory removed after
/// it was queued may have been renamed, not deleted, and its new name was
/// never listed, so the walk goes on but reports `false`: the caller must
/// not trust what it found and may walk again. A directory that stays gone on
/// the second walk leaves the tree a search begun after its removal would
/// see, so the box runs with what that walk found.
pub(super) fn walk(
    root: &Path,
    bounds: Bounds,
    sensitive: &dyn Fn(&str, bool) -> bool,
    visit: impl FnMut(&Path, &str, Entry<'_>),
) -> Result<bool, RestrictedPytestError> {
    counting(root, bounds, sensitive, visit).map(|(stable, _)| stable)
}

/// [`walk`], also saying how much it listed.
pub(super) fn counting(
    root: &Path,
    bounds: Bounds,
    sensitive: &dyn Fn(&str, bool) -> bool,
    mut visit: impl FnMut(&Path, &str, Entry<'_>),
) -> Result<(bool, Counts), RestrictedPytestError> {
    let started = Instant::now();
    let mut counts = Counts::default();
    let mut stable = true;
    let mut lister = Lister::default();
    let mut pending = Folders::new(Folder {
        directory: root.to_path_buf(),
        relative: String::new(),
        package: false,
    });
    while let Some((folder, opened)) = pending.next(&mut lister, counts.all) {
        let Folder {
            relative, package, ..
        } = folder;
        match opened {
            Ok(()) => {}
            // Removed after its parent was listed. The root itself must be
            // there: it was resolved before the search began.
            // One the box withholds by name refuses, like a file so named.
            Err(error) if gone(&error) && !relative.is_empty() => {
                if sensitive(&relative, package) {
                    return Err(unfound());
                }
                stable = false;
                continue;
            }
            Err(_) => return Err(unfound()),
        }
        let in_git = relative == ".git" || relative.starts_with(".git/");
        while let Some(entry) = lister.next_entry() {
            counts.all += 1;
            counts.in_git += usize::from(in_git);
            if counts.all > bounds.entries {
                return Err(budget());
            }
            if started.elapsed() > bounds.time {
                return Err(slow());
            }
            let entry = match entry {
                Ok(entry) => entry,
                // The listing itself failed because its directory went away.
                Err(error) if gone(&error) => {
                    stable = false;
                    continue;
                }
                Err(_) => return Err(unfound()),
            };
            // Matched as text; a name that is not text keeps every character
            // it can, and a protected suffix such as `/.env` stays intact.
            let name = entry.name().to_string_lossy().into_owned();
            let path = if relative.is_empty() {
                name.clone()
            } else {
                format!("{relative}/{name}")
            };
            let kind = match entry.kind() {
                Ok(kind) => kind,
                // Removed after it was listed, as what is not known: a
                // directory renamed away must be looked for again.
                Err(error) if gone(&error) => {
                    if sensitive(&path, package) {
                        return Err(unfound());
                    }
                    stable = false;
                    continue;
                }
                Err(_) => return Err(unfound()),
            };
            #[cfg(test)]
            super::race::seen(root, &path);
            if kind == Kind::Folder {
                let store = name == "node_modules"
                    || (name == "objects" && (relative == ".git" || relative.ends_with("/.git")));
                pending.push(Folder {
                    directory: entry.path(),
                    relative: path,
                    package: package || store,
                });
                continue;
            }
            if kind == Kind::File || kind == Kind::Link {
                let full = entry.path();
                let single = || {
                    let single = lister.single(&entry);
                    #[cfg(test)]
                    let single = single.filter(|_| !super::race::each_read());
                    single
                };
                let metadata = || match entry.metadata() {
                    Ok(metadata) if metadata.is_file() => Stat::File(metadata),
                    Err(error) if gone(&error) => Stat::Gone,
                    _ => Stat::Unreadable,
                };
                visit(
                    &full,
                    &path,
                    Entry {
                        link: kind == Kind::Link,
                        package,
                        single: &single,
                        metadata: &metadata,
                    },
                );
            }
        }
    }
    Ok((stable, counts))
}

/// An entry removed after its directory was listed.
pub(super) fn gone(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
}

pub(super) fn unfound() -> RestrictedPytestError {
    RestrictedPytestError::new(
        LINKED_PROTECTED_REASON_CODE,
        "HOL Guard did not run this command in its workspace sandbox: a protected file in the \
         workspace has a second hard-linked name the sandbox could not find.",
    )
}

pub(super) fn budget() -> RestrictedPytestError {
    RestrictedPytestError::new(
        LINK_CHECK_BUDGET_REASON_CODE,
        "HOL Guard did not run this command in its workspace sandbox: the workspace is too large \
         to check its protected files for hard links.",
    )
}

/// The search ran out of time, which says how busy the machine is and not
/// that the workspace is too large.
fn slow() -> RestrictedPytestError {
    RestrictedPytestError::new(
        LINK_CHECK_SLOW_REASON_CODE,
        "HOL Guard did not run this command in its workspace sandbox: checking the workspace's \
         protected files for hard links took too long.",
    )
}

/// The nested repository a `HEAD` or a `.git` pointer marks. On a disk that
/// ignores case Git takes either name in any case.
pub(super) fn nested_repository(path: &Path, relative: &str) -> Option<PathBuf> {
    let named = |suffix: &str| {
        relative
            .len()
            .checked_sub(suffix.len())
            .and_then(|start| relative.get(start..))
            .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
    };
    let repository = if named("/.git/HEAD") {
        path.parent()?.parent()?
    } else if named("/.git") {
        path.parent()?
    } else {
        return None;
    };
    let exact = relative.ends_with("/.git/HEAD") || relative.ends_with("/.git");
    (exact || repository.join(".git").exists()).then(|| repository.to_path_buf())
}

/// Every name under `roots` of the files `wanted` picks. The names of a file
/// outside the roots cannot be checked against its link count, so a walk that
/// lost sight of a directory, or met a file it could not identify, is not
/// used: it is repeated once from the start, and then refuses.
pub(super) fn every_name(
    roots: &[PathBuf],
    bounds: Bounds,
    wanted: impl Fn(&FileId) -> bool,
) -> Result<BTreeMap<FileId, BTreeSet<PathBuf>>, RestrictedPytestError> {
    for _ in 0..2 {
        let mut names: BTreeMap<FileId, BTreeSet<PathBuf>> = BTreeMap::new();
        let (mut stable, mut identified) = (true, true);
        for root in roots {
            stable &= walk(root, bounds, &|_, _| false, |path, _, entry| {
                // A file with one name that no one looks for needs no reading.
                if entry.link || (entry.single)().is_some_and(|id| !wanted(&id)) {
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
