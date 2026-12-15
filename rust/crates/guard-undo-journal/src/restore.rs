//! Putting kept state back.
//!
//! Restore first keeps the state it is about to replace, as a new record in
//! the same session, so a restore can itself be undone. It then writes
//! through directory descriptors reached without following links, so it
//! never writes outside the record's root.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::AsFd;
use std::path::PathBuf;

use crate::at;
use crate::capture::{keep_named, leaf_of, Depth, Named};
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
    /// The record keeping what the restore replaced.
    pub undo: Option<String>,
}

struct Target {
    prior: Prior,
    /// Where a kept file's bytes live.
    blob: Option<PathBuf>,
}

/// Restores a selection.
pub fn restore(journal: &Journal, selection: &Selection, budget: Budget) -> Result<Restored> {
    let (digest, plan) = plan(journal, selection)?;
    let mut restored = Restored::default();
    for (root, targets) in plan {
        let named: Vec<Named> = targets
            .iter()
            .map(|(path, target)| Named {
                path: path.clone(),
                depth: if matches!(target.prior, Prior::Dir { .. }) {
                    Depth::Entry
                } else {
                    Depth::Tree
                },
            })
            .collect();
        let mut writer = journal.begin_in(&digest, &root, Origin::Restore)?;
        keep_named(&mut writer, &root, &named, budget)?;
        let undo = writer.commit()?;
        apply(&root, &targets, &mut restored)?;
        restored.undo = undo.or(restored.undo.take());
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
            add(journal, &digest, &record, &mut plan, |_| true);
            digest
        }
        Selection::Session(digest) => {
            for record in journal.calls_in(digest)? {
                add(journal, digest, &record, &mut plan, |_| true);
            }
            if plan.is_empty() {
                return Err(not_found);
            }
            digest.clone()
        }
        Selection::Path { root, path } => {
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
            add(journal, &digest, &record, &mut plan, |kept| {
                kept == path.as_slice()
            });
            digest
        }
    };
    Ok((digest, plan))
}

/// Adds a record's entries the filter selects, keeping the earliest state
/// of each path: records arrive oldest first.
fn add(
    journal: &Journal,
    digest: &str,
    record: &CallRecord,
    plan: &mut Plan,
    mut select: impl FnMut(&[u8]) -> bool,
) {
    let Some(root) = decode(&record.root).map(|bytes| PathBuf::from(at::name(&bytes))) else {
        return;
    };
    let targets = plan.entry(root).or_default();
    for kept in &record.entries {
        let Some(path) = decode(&kept.path) else {
            continue;
        };
        if components(&path).is_none() || !select(&path) || targets.contains_key(&path) {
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
            },
        );
    }
}

/// Removes what should be absent, deepest first, then puts back the rest,
/// shallowest first, so a directory exists before what goes in it.
fn apply(
    root: &std::path::Path,
    targets: &BTreeMap<Vec<u8>, Target>,
    restored: &mut Restored,
) -> Result<()> {
    let root_fd = at::open_root(root).map_err(crate::unavailable("cannot open a writable root"))?;
    let depth = |path: &[u8]| path.iter().filter(|byte| **byte == b'/').count();
    let mut absent: Vec<&Vec<u8>> = targets
        .iter()
        .filter(|(_, target)| target.prior == Prior::Absent)
        .map(|(path, _)| path)
        .collect();
    absent.sort_by_key(|path| std::cmp::Reverse(depth(path)));
    for path in absent {
        let parts = components(path).unwrap_or_default();
        match at::open_parent(root_fd.as_fd(), &parts) {
            Ok(Some(parent)) if at::remove_tree(parent.as_fd(), leaf_of(path)).is_ok() => {
                restored.paths += 1
            }
            Ok(None) => restored.paths += 1,
            _ => restored.skipped += 1,
        }
    }
    let mut present: Vec<(&Vec<u8>, &Target)> = targets
        .iter()
        .filter(|(_, target)| target.prior != Prior::Absent)
        .collect();
    present.sort_by_key(|(path, _)| depth(path));
    for (path, target) in present {
        let parts = components(path).unwrap_or_default();
        let parent = match at::open_parent(root_fd.as_fd(), &parts) {
            Ok(Some(parent)) => parent,
            _ => {
                restored.skipped += 1;
                continue;
            }
        };
        let leaf = leaf_of(path);
        let done = match &target.prior {
            Prior::Dir { mode } => at::ensure_dir(parent.as_fd(), leaf, *mode).is_ok(),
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
    Ok(())
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod tests;
