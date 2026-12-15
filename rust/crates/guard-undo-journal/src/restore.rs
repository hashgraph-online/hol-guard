//! Putting kept state back.
//!
//! Restore first keeps the state it is about to replace, as a new record in
//! the same session, so a restore can itself be undone. It then writes
//! through directory descriptors reached without following links, so it
//! never writes outside the record's root.
//!
//! A restore pins the journal from planning to the last write, so expiry
//! cannot remove a kept copy part way, and holds the restore gate as long,
//! so two restores never interleave. A restore that touches several roots
//! writes one record per root, tied by a group: undoing any of them undoes
//! the whole restore.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::AsFd;
use std::path::PathBuf;

use crate::at;
use crate::capture::{keep_for_restore, leaf_of, Depth, Named};
use crate::record::{components, decode, CallRecord, Origin, Prior};
use crate::store::Journal;
use crate::{Budget, JournalError, Result};

/// What to restore.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Every path one call changed, as it was before that call.
    Call(String),
    /// Every path a session changed, as it was before the session's first
    /// change to it.
    Session(String),
    /// One path, as it was before the last recorded change to it.
    Path { root: PathBuf, path: Vec<u8> },
}

/// What a restore did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restored {
    /// Paths put back.
    pub paths: usize,
    /// Paths that could not be put back: a missing blob, or a parent that is
    /// no longer a directory.
    pub skipped: usize,
    /// A record keeping what the restore replaced. When the restore touched
    /// several roots, restoring this call restores all of their records.
    pub undo: Option<String>,
}

struct Target {
    prior: Prior,
    /// Where a kept file's bytes live.
    blob: Option<PathBuf>,
    /// A directory a later call in the selection found missing and
    /// created again: what is in it now was made after the earliest state,
    /// so the whole tree is replaced by that state, not merged into.
    replace: bool,
}

/// Restores a selection.
pub fn restore(journal: &Journal, selection: &Selection, budget: Budget) -> Result<Restored> {
    let _gate = journal.restore_gate()?;
    let _pin = journal.pin()?;
    let (digest, plan) = plan(journal, selection)?;
    let group = crate::store::new_call_id()?;
    let mut restored = Restored::default();
    for (root, targets) in plan {
        let named: Vec<Named> = targets
            .iter()
            .map(|(path, target)| Named {
                path: path.clone(),
                depth: if matches!(target.prior, Prior::Dir { .. }) && !target.replace {
                    Depth::Entry
                } else {
                    Depth::Tree
                },
            })
            .collect();
        let mut writer = journal.begin_in(&digest, &root, Origin::Restore)?;
        writer.set_group(&group);
        keep_for_restore(&mut writer, &named, budget)?;
        let undo = writer.commit()?;
        apply(&root, &targets, &mut restored)?;
        restored.undo = restored.undo.take().or(undo);
    }
    Ok(restored)
}

type Plan = BTreeMap<PathBuf, BTreeMap<Vec<u8>, Target>>;

fn plan(journal: &Journal, selection: &Selection) -> Result<(String, Plan)> {
    let mut plan = Plan::new();
    let not_found = JournalError::Unavailable("nothing in the journal matches");
    let digest = match selection {
        Selection::Call(call) => {
            let (digest, record) = journal.find_call(call)?.ok_or(not_found)?;
            match &record.group {
                // One record of a restore's group: undo every root it wrote.
                Some(group) => {
                    for member in journal.calls_in(&digest)? {
                        if member.group.as_ref() == Some(group) {
                            add(journal, &digest, &member, &mut plan, |_, _| true);
                        }
                    }
                }
                None => add(journal, &digest, &record, &mut plan, |_, _| true),
            }
            digest
        }
        Selection::Session(digest) => {
            for record in journal.calls_in(digest)? {
                add(journal, digest, &record, &mut plan, |_, _| true);
            }
            if plan.is_empty() {
                return Err(not_found);
            }
            digest.clone()
        }
        Selection::Path { root, path } => {
            // Records hold resolved roots.
            let root = root.canonicalize().unwrap_or_else(|_| root.clone());
            let root_hex = crate::record::encode(root.as_os_str().as_encoded_bytes());
            let path_hex = crate::record::encode(path);
            let mut newest: Option<(String, CallRecord)> = None;
            for session in journal.sessions()? {
                for record in session.calls {
                    let holds = record.root == root_hex
                        && record.entries.iter().any(|kept| kept.path == path_hex);
                    if holds
                        && newest
                            .as_ref()
                            .is_none_or(|(_, best)| record.call > best.call)
                    {
                        newest = Some((session.digest.clone(), record));
                    }
                }
            }
            let (digest, record) = newest.ok_or(not_found)?;
            // The path, and every directory above it the record kept, so a
            // file a recursive delete removed comes back with its parents.
            add(journal, &digest, &record, &mut plan, |kept, prior| {
                kept == path.as_slice()
                    || (matches!(prior, Prior::Dir { .. })
                        && path.len() > kept.len()
                        && path.starts_with(kept)
                        && path[kept.len()] == b'/')
            });
            digest
        }
    };
    Ok((digest, plan))
}

/// Adds a record's entries the filter selects, keeping the earliest state
/// of each path: records arrive oldest first. A later record that found a
/// kept directory missing and recorded it as created marks it replaced.
fn add(
    journal: &Journal,
    digest: &str,
    record: &CallRecord,
    plan: &mut Plan,
    mut select: impl FnMut(&[u8], &Prior) -> bool,
) {
    let Some(root) = decode(&record.root).map(|bytes| PathBuf::from(at::name(&bytes))) else {
        return;
    };
    let targets = plan.entry(root).or_default();
    for kept in &record.entries {
        let Some(path) = decode(&kept.path) else {
            continue;
        };
        if components(&path).is_none() || !select(&path, &kept.prior) {
            continue;
        }
        if let Some(earlier) = targets.get_mut(&path) {
            if kept.prior == Prior::Absent && matches!(earlier.prior, Prior::Dir { .. }) {
                earlier.replace = true;
            }
            continue;
        }
        let blob = match &kept.prior {
            Prior::File { blob, .. } => journal.blob(digest, &record.call, blob),
            _ => None,
        };
        targets.insert(
            path,
            Target {
                prior: kept.prior.clone(),
                blob,
                replace: false,
            },
        );
    }
}

/// Removes what should be absent, and each replaced directory, deepest
/// first, then puts back the rest, shallowest first, so a directory exists
/// before what goes in it. A directory stays open to its owner until its
/// contents are back; the kept modes are set last, deepest first, so a
/// read-only directory is filled before it closes. A parent the selection
/// does not name, left read-only, is opened to its owner the same way and
/// given its mode back at the end.
fn apply(
    root: &std::path::Path,
    targets: &BTreeMap<Vec<u8>, Target>,
    restored: &mut Restored,
) -> Result<()> {
    let root_fd = at::open_root(root).map_err(crate::unavailable("cannot open a writable root"))?;
    let depth = |path: &[u8]| path.iter().filter(|byte| **byte == b'/').count();
    let mut absent: Vec<&Vec<u8>> = targets
        .iter()
        .filter(|(_, target)| target.prior == Prior::Absent || target.replace)
        .map(|(path, _)| path)
        .collect();
    absent.sort_by_key(|path| std::cmp::Reverse(depth(path)));
    let mut opened = Opened::default();
    for path in absent {
        let parts = components(path).unwrap_or_default();
        let replace = targets.get(path).is_some_and(|target| target.replace);
        match opened.parent(root_fd.as_fd(), path, &parts) {
            Ok(Some(parent)) if at::remove_tree(parent.as_fd(), leaf_of(path)).is_ok() => {
                if !replace {
                    restored.paths += 1
                }
            }
            Ok(None) => {
                if !replace {
                    restored.paths += 1
                }
            }
            _ => restored.skipped += 1,
        }
    }
    let mut present: Vec<(&Vec<u8>, &Target)> = targets
        .iter()
        .filter(|(_, target)| target.prior != Prior::Absent)
        .collect();
    present.sort_by_key(|(path, _)| depth(path));
    let mut modes: Vec<(&Vec<u8>, u32)> = Vec::new();
    for (path, target) in present {
        let parts = components(path).unwrap_or_default();
        let parent = match opened.parent(root_fd.as_fd(), path, &parts) {
            Ok(Some(parent)) => parent,
            _ => {
                restored.skipped += 1;
                continue;
            }
        };
        let leaf = leaf_of(path);
        let done = match &target.prior {
            Prior::Dir { mode } => {
                let made = at::ensure_dir(parent.as_fd(), leaf, *mode | 0o700).is_ok();
                if made {
                    modes.push((path, *mode));
                }
                made
            }
            Prior::Link { target: link } => decode(link)
                .is_some_and(|link| at::replace_link(parent.as_fd(), leaf, &link).is_ok()),
            Prior::File { mode, .. } => target
                .blob
                .as_ref()
                .and_then(|blob| File::open(blob).ok())
                .is_some_and(|mut source| {
                    at::replace_file(parent.as_fd(), leaf, &mut source, *mode).is_ok()
                }),
            Prior::Absent => true,
        };
        if done {
            restored.paths += 1;
        } else {
            restored.skipped += 1;
        }
    }
    let named: BTreeSet<&[u8]> = modes.iter().map(|(path, _)| path.as_slice()).collect();
    let mut modes: Vec<(&[u8], u32)> = modes
        .iter()
        .map(|(path, mode)| (path.as_slice(), *mode))
        .chain(
            opened
                .widened
                .iter()
                .filter(|(path, _)| !named.contains(path.as_slice()))
                .map(|(path, mode)| (path.as_slice(), *mode)),
        )
        .collect();
    modes.sort_by_key(|(path, _)| std::cmp::Reverse(depth(path)));
    for (path, mode) in modes {
        if path.is_empty() {
            let _ = nix::sys::stat::fchmod(root_fd.as_fd(), at::perm(mode));
            continue;
        }
        let parts = components(path).unwrap_or_default();
        if let Ok(Some(parent)) = at::open_parent(root_fd.as_fd(), &parts) {
            let _ = at::ensure_dir(parent.as_fd(), leaf_of(path), mode);
        }
    }
    Ok(())
}

/// The parents a restore opened, and the modes of those it had to open to
/// their owner.
#[derive(Default)]
struct Opened {
    /// A parent's path (empty for the root) and the mode it had.
    widened: BTreeMap<Vec<u8>, u32>,
}

impl Opened {
    /// The directory that holds `path`'s last component, writable by its
    /// owner. `Ok(None)` when an ancestor is missing.
    fn parent(
        &mut self,
        root: std::os::fd::BorrowedFd<'_>,
        path: &[u8],
        parts: &[&[u8]],
    ) -> nix::Result<Option<std::os::fd::OwnedFd>> {
        let Some(parent) = at::open_parent(root, parts)? else {
            return Ok(None);
        };
        let stat = nix::sys::stat::fstat(parent.as_fd())?;
        let mode = at::mode(&stat);
        if mode & 0o300 != 0o300 {
            let cut = path.len() - leaf_of(path).len();
            let key = path[..cut.saturating_sub(1)].to_vec();
            self.widened.entry(key).or_insert(mode);
            nix::sys::stat::fchmod(parent.as_fd(), at::perm(mode | 0o700))?;
        }
        Ok(Some(parent))
    }
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod tests;
