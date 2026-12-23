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
//! the whole restore. Every root is opened and kept before any is written,
//! so a root that cannot be kept leaves all of them as they are.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::PathBuf;

use crate::at;
use crate::capture::{keep_for_restore, leaf_of, Depth, Named};
use crate::record::{components, decode, CallRecord, Origin, Prior};
use crate::store::{BlobRef, CallWriter, Journal};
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
    blob: Option<BlobRef>,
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
    if plan
        .values()
        .flat_map(|root| root.targets.values())
        .any(|target| matches!(target.prior, Prior::File { .. }) && target.blob.is_none())
    {
        return Err(JournalError::Unavailable(
            "an unsupported undo blob prevents a complete restore",
        ));
    }
    let group = crate::store::new_call_id()?;
    // Open and keep every root before writing any. A writer dropped before
    // its commit leaves nothing behind, so a root that cannot be opened or
    // kept fails the restore with every root unchanged.
    let mut prepared: Vec<(OwnedFd, CallWriter)> = Vec::with_capacity(plan.len());
    for (root, RootPlan { metadata, targets }) in &plan {
        let root_fd =
            at::open_root(root).map_err(crate::unavailable("cannot open a writable root"))?;
        let mut writer = journal.begin_in(&digest, root, Origin::Restore)?;
        writer.set_group(&group);
        keep_for_restore(&mut writer, &named(targets), budget, *metadata)?;
        prepared.push((root_fd, writer));
    }
    let mut roots = Vec::with_capacity(prepared.len());
    let mut kept: Vec<String> = Vec::new();
    for (root_fd, writer) in prepared {
        match writer.commit() {
            Ok(call) => kept.extend(call),
            Err(error) => {
                // Nothing is written yet, so the records already committed
                // keep only the state as it stands: remove them with the
                // restore they were for.
                for call in &kept {
                    let _ = journal.remove_call(&digest, call);
                }
                return Err(error);
            }
        }
        roots.push(root_fd);
    }
    let mut restored = Restored {
        undo: kept.first().cloned(),
        ..Restored::default()
    };
    for (root_fd, root_plan) in roots.iter().zip(plan.values()) {
        apply(root_fd.as_fd(), &root_plan.targets, &mut restored);
    }
    Ok(restored)
}

/// The paths to keep before a root is written: a directory merged into
/// keeps its own entry, and anything replaced keeps its whole tree.
fn named(targets: &BTreeMap<Vec<u8>, Target>) -> Vec<Named> {
    targets
        .iter()
        .map(|(path, target)| Named {
            path: path.clone(),
            depth: if matches!(target.prior, Prior::Dir { .. }) && !target.replace {
                Depth::Entry
            } else {
                Depth::Tree
            },
        })
        .collect()
}

/// What a restore writes under one root.
#[derive(Default)]
struct RootPlan {
    /// Whether any selected record kept this root as Git metadata.
    metadata: bool,
    targets: BTreeMap<Vec<u8>, Target>,
}

type Plan = BTreeMap<PathBuf, RootPlan>;

fn plan(journal: &Journal, selection: &Selection) -> Result<(String, Plan)> {
    let mut plan = Plan::new();
    let not_found = JournalError::Unavailable("nothing in the journal matches");
    let digest = match selection {
        Selection::Call(call) => {
            let (digest, record) = journal.find_call_for_restore(call)?.ok_or(not_found)?;
            match &record.group {
                // One record of a restore's group: undo every root it wrote.
                // Re-read its full session and require the chosen member
                // still belongs to the group before building the plan.
                Some(group) => {
                    let records = journal.calls_for_restore(&digest)?;
                    if !records
                        .iter()
                        .any(|member| member.call == *call && member.group.as_ref() == Some(group))
                    {
                        return Err(JournalError::Unavailable(
                            "the selected undo group changed during planning",
                        ));
                    }
                    for member in &records {
                        if member.group.as_ref() == Some(group) {
                            add(journal, &digest, member, &mut plan, |_, _| true);
                        }
                    }
                }
                // A supported standalone call has no group membership
                // to discover. Unrelated history cannot change its plan.
                None => add(journal, &digest, &record, &mut plan, |_, _| true),
            }
            digest
        }
        Selection::Session(digest) => {
            for record in journal.calls_for_restore(digest)? {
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
            for session in journal.sessions_for_restore()? {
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
/// kept directory missing, or found something other than a directory there,
/// marks it replaced. A path first recorded below a replaced directory was
/// first seen in the later tree, which the earliest state does not hold, so
/// it is left out: restoring the replaced directory removes it.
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
    let root_plan = plan.entry(root).or_default();
    root_plan.metadata |= record.metadata;
    let targets = &mut root_plan.targets;
    let entries: Vec<(Vec<u8>, &Prior)> = record
        .entries
        .iter()
        .filter_map(|kept| {
            let path = decode(&kept.path)?;
            (components(&path).is_some() && select(&path, &kept.prior))
                .then_some((path, &kept.prior))
        })
        .collect();
    for (path, prior) in &entries {
        if let Some(earlier) = targets.get_mut(path) {
            if !matches!(prior, Prior::Dir { .. }) && matches!(earlier.prior, Prior::Dir { .. }) {
                earlier.replace = true;
            }
        }
    }
    for (path, prior) in entries {
        if targets.contains_key(&path) || below_replaced(targets, &path) {
            continue;
        }
        let blob = match prior {
            Prior::File { blob, .. } => journal.blob(digest, &record.call, blob),
            _ => None,
        };
        targets.insert(
            path,
            Target {
                prior: prior.clone(),
                blob,
                replace: false,
            },
        );
    }
}

/// Whether a directory above `path` is replaced, or was absent in the
/// earliest state: restoring it removes the whole tree, `path` included.
fn below_replaced(targets: &BTreeMap<Vec<u8>, Target>, path: &[u8]) -> bool {
    path.iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'/')
        .any(|(cut, _)| {
            targets
                .get(&path[..cut])
                .is_some_and(|target| target.replace || target.prior == Prior::Absent)
        })
}

/// Removes what should be absent, and each replaced directory, deepest
/// first, then puts back the rest, shallowest first, so a directory exists
/// before what goes in it. A directory stays open to its owner until its
/// contents are back; the kept modes are set last, deepest first, so a
/// read-only directory is filled before it closes. A parent the selection
/// does not name, left read-only, is opened to its owner the same way and
/// given its mode back at the end.
fn apply(root_fd: BorrowedFd<'_>, targets: &BTreeMap<Vec<u8>, Target>, restored: &mut Restored) {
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
        match opened.parent(root_fd, path, &parts) {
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
        let parent = match opened.parent(root_fd, path, &parts) {
            Ok(Some(parent)) => parent,
            _ => {
                restored.skipped += 1;
                continue;
            }
        };
        let leaf = leaf_of(path);
        let done =
            match &target.prior {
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
                    .and_then(BlobRef::open)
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
        if !set_mode(root_fd, path, mode) {
            restored.skipped += 1;
        }
    }
}

/// Gives a directory its mode back on the directory itself, never creating
/// or replacing a path, so it cannot undo what this restore put back.
/// `false` when the path is gone or is no longer a directory.
fn set_mode(root: BorrowedFd<'_>, path: &[u8], mode: u32) -> bool {
    if path.is_empty() {
        return nix::sys::stat::fchmod(root, at::perm(mode)).is_ok();
    }
    let parts = components(path).unwrap_or_default();
    let Ok(Some(parent)) = at::open_parent(root, &parts) else {
        return false;
    };
    at::open_dir(parent.as_fd(), leaf_of(path))
        .and_then(|dir| nix::sys::stat::fchmod(dir.as_fd(), at::perm(mode)))
        .is_ok()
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

#[cfg(test)]
#[path = "restore_preflight_tests.rs"]
mod preflight_tests;
