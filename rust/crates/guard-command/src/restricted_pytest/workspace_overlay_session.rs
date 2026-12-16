//! Sync for a Linux session envelope's overlay (ADR 0032).
//!
//! A per-call box applies its upper layer once, and one denied change
//! discards the run. A session envelope keeps its overlay mounted for the
//! whole session and syncs it many times, so each change is decided on its
//! own: a denied change is held and stays in the upper layer, and the rest
//! still reach the workspace.
//!
//! The session's record keeps, for each path a sync has settled, the state
//! the live path held afterwards. A later sync compares the live path with
//! it, so an edit made on the host since then is never overwritten: if the
//! envelope also changed the path, the path is a conflict, and otherwise the
//! envelope merely has an older copy. Either way the path and everything
//! below it waits.
//!
//! A sync runs in two steps. The check names the paths it would apply, so the
//! caller can keep their undo record. The apply then applies only those
//! paths, so a write the envelope makes in between is never applied without
//! a record.

use super::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::ffi::OsStrExt;

/// The live state a sync settled for each path, relative to the workspace.
pub(crate) type Record = BTreeMap<PathBuf, String>;

/// What one sync decided.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Synced {
    /// Paths applied, or that the check would apply.
    pub(crate) applied: Vec<PathBuf>,
    /// Paths the protected-path denials hold.
    pub(crate) held: Vec<PathBuf>,
    /// Paths changed both on the host and in the envelope since the last sync.
    pub(crate) conflicts: Vec<PathBuf>,
    /// Paths a sync could not apply, such as one whose parent the host removed.
    pub(crate) failed: Vec<PathBuf>,
    /// Paths left for a later sync: below a path that waits, or written
    /// after the check named the paths to apply.
    pub(crate) pending: Vec<PathBuf>,
}

const ABSENT: &str = "absent";
const DIRECTORY: &str = "dir";

/// A path's state, without following a symlink: its kind, and for a file its
/// mode and content digest, for a symlink its target's digest.
pub(crate) fn state(path: &Path) -> Result<String, RestrictedPytestError> {
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(ABSENT.to_owned()),
        Err(_) => return Err(failed()),
    };
    let file_type = metadata.file_type();
    if file_type.is_dir() {
        return Ok(DIRECTORY.to_owned());
    }
    if file_type.is_symlink() {
        let target = fs::read_link(path).map_err(|_| failed())?;
        let digest = Sha256::digest(target.as_os_str().as_bytes());
        return Ok(format!("link:{}", hex::encode(digest)));
    }
    if !file_type.is_file() {
        return Ok("other".to_owned());
    }
    let mut hasher = Sha256::new();
    let mut file = crate::pretool::regular_file::open_regular(path).map_err(|_| failed())?;
    std::io::copy(&mut file, &mut hasher).map_err(|_| failed())?;
    Ok(format!(
        "file:{:o}:{}",
        metadata.mode() & 0o777,
        hex::encode(hasher.finalize())
    ))
}

/// The state the live path will hold once `change` is applied. A directory
/// the envelope created or replaced carries the identity of its upper-layer
/// copy, so a later replacement inside the envelope reads as a new change
/// even though the live path is a directory both times. A file is read
/// without following a link at any component, since the envelope can swap
/// an entry for a link while the sync runs.
fn wanted(change: &Change, upper: &Path) -> Result<String, RestrictedPytestError> {
    let source = upper.join(&change.relative);
    match change.kind {
        Kind::Whiteout => Ok(ABSENT.to_owned()),
        Kind::Directory => Ok(DIRECTORY.to_owned()),
        Kind::NewDirectory => {
            let metadata = source.symlink_metadata().map_err(|_| failed())?;
            if !metadata.is_dir() {
                return Err(failed());
            }
            Ok(format!("{DIRECTORY}@{}:{}", metadata.dev(), metadata.ino()))
        }
        Kind::Symlink => state(&source),
        Kind::File => {
            let mut file = open_beneath(upper, &change.relative).map_err(|_| failed())?;
            let mode = file.metadata().map_err(|_| failed())?.mode() & 0o777;
            let mut hasher = Sha256::new();
            std::io::copy(&mut file, &mut hasher).map_err(|_| failed())?;
            Ok(format!("file:{mode:o}:{}", hex::encode(hasher.finalize())))
        }
    }
}

/// Whether the live path still holds the state a sync recorded for it. A
/// directory recorded with its upper-layer identity is any live directory.
fn holds(recorded: &str, live: &str) -> bool {
    recorded == live
        || (live == DIRECTORY
            && recorded
                .strip_prefix(DIRECTORY)
                .is_some_and(|rest| rest.starts_with('@')))
}

/// Recorded paths strictly below `relative`.
fn recorded_below(record: &Record, relative: &Path) -> Vec<PathBuf> {
    record
        .range(relative.to_path_buf()..)
        .map(|(path, _)| path)
        .take_while(|path| path.starts_with(relative))
        .filter(|path| *path != relative)
        .cloned()
        .collect()
}

/// Whether the path's status changed at or after `since`, nanoseconds
/// since the epoch. Only the host and a sync write the workspace, and a sync
/// records every path it writes, so an unrecorded path changed since the
/// session started was changed on the host.
fn changed_since(path: &Path, since: Option<u64>) -> bool {
    let Some(since) = since else {
        return false;
    };
    path.symlink_metadata().is_ok_and(|metadata| {
        let changed =
            i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec());
        changed >= i128::from(since)
    })
}

/// Whether the host may have removed `relative` since the session started:
/// its parent changed since then, and no sync wrote into the parent. A path
/// that existed at launch leaves no other trace once the host removes it.
fn host_removed(record: &Record, relative: &Path, workspace: &Path, since: Option<u64>) -> bool {
    let parent = relative.parent().unwrap_or(Path::new(""));
    let synced_into = record
        .range(parent.to_path_buf()..)
        .map(|(path, _)| path)
        .take_while(|path| path.starts_with(parent))
        .any(|path| path.parent() == Some(parent));
    !synced_into && changed_since(&workspace.join(parent), since)
}

/// Whether the host changed anything below the live directory at
/// `relative` since a sync settled it or, for a path no sync settled, since
/// the session started. Removing or replacing the directory would discard
/// that edit.
///
/// `at` is where the directory is now: its workspace path, or where a sync
/// moved it aside.
fn host_changed_below(
    record: &Record,
    relative: &Path,
    at: &Path,
    since: Option<u64>,
    budget: &mut usize,
) -> Result<bool, RestrictedPytestError> {
    let mut pending = vec![PathBuf::new()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(at.join(&directory)).map_err(|_| failed())? {
            let entry = entry.map_err(|_| failed())?;
            *budget = budget.checked_sub(1).ok_or_else(failed)?;
            let below = directory.join(entry.file_name());
            let path = relative.join(&below);
            let live = at.join(&below);
            let changed = match record.get(&path) {
                Some(recorded) => !holds(recorded, &state(&live)?),
                None => changed_since(&live, since),
            };
            if changed {
                return Ok(true);
            }
            if entry.file_type().map_err(|_| failed())?.is_dir() {
                pending.push(below);
            }
        }
    }
    Ok(false)
}

/// Apply `change` only while the live path still holds `live`, the state
/// the sync just compared. The live entry is first moved aside, then compared
/// again: a host edit made since the comparison puts it back and reads as a
/// conflict (`Ok(false)`), so the edit is never replaced. The entry moved
/// aside is removed once the change is in place, and put back if it fails.
/// An applied file or symlink carries the state it installed.
fn apply_guarded(
    change: &Change,
    upper: &Path,
    workspace: &Path,
    live: &str,
    record: &Record,
    since: Option<u64>,
) -> Result<Option<Option<String>>, RestrictedPytestError> {
    if change.kind == Kind::Directory {
        return apply_change(change, upper, workspace).map(Some);
    }
    let target = workspace.join(&change.relative);
    let aside = if live == ABSENT {
        None
    } else {
        let aside = stage(&target, |aside| {
            match aside.symlink_metadata() {
                Ok(_) => return Err(std::io::ErrorKind::AlreadyExists.into()),
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
                Err(_) => {}
            }
            fs::rename(&target, aside)
        })?;
        // Every step after the move puts the entry back when it fails.
        match state(&aside) {
            Ok(held) if holds(live, &held) => {}
            Ok(_) => return restore(&aside, &target).map(|()| None),
            Err(error) => return restore(&aside, &target).and(Err(error)),
        }
        // A directory reads the same whatever it holds, so what is below it
        // is compared again once nothing can change it in place.
        if live == DIRECTORY {
            let mut budget = MAX_ENTRIES;
            match host_changed_below(record, &change.relative, &aside, since, &mut budget) {
                Ok(false) => {}
                Ok(true) => return restore(&aside, &target).map(|()| None),
                Err(error) => return restore(&aside, &target).and(Err(error)),
            }
        }
        Some(aside)
    };
    match state(&target) {
        Ok(now) if now == ABSENT => {}
        Ok(_) => {
            // The host made the path while the live entry was aside.
            if let Some(aside) = &aside {
                let _ = remove(aside);
            }
            return Ok(None);
        }
        Err(error) => {
            if let Some(aside) = &aside {
                restore(aside, &target)?;
            }
            return Err(error);
        }
    }
    match apply_change(change, upper, workspace) {
        Ok(installed) => {
            if let Some(aside) = &aside {
                let _ = remove(aside);
            }
            Ok(Some(installed))
        }
        Err(error) => {
            if let Some(aside) = &aside {
                let _ = remove(&target);
                restore(aside, &target)?;
            }
            Err(error)
        }
    }
}

/// Put an entry moved aside back at `target`, never over something the host
/// made there meanwhile. An entry that cannot go back is reported, so the
/// path reads as failed rather than silently missing.
fn restore(aside: &Path, target: &Path) -> Result<(), RestrictedPytestError> {
    if target.symlink_metadata().is_ok() {
        return Err(failed());
    }
    fs::rename(aside, target).map_err(|_| failed())
}

/// Check the session overlay in `upper` against `workspace`, and when
/// `apply` names the paths a check returned, apply those of them that still
/// pass. `record` is updated for every path settled.
pub(crate) fn sync(
    upper: &Path,
    workspace: &Path,
    write_denials: &[PathBuf],
    record: &mut Record,
    apply: Option<&BTreeSet<PathBuf>>,
    since: Option<u64>,
) -> Result<Synced, RestrictedPytestError> {
    let denials = Denials::new(workspace, write_denials)?;
    let changes = changes(upper, workspace)?;
    let mut synced = Synced::default();
    // Paths whose subtree waits: nothing below a path that was not settled
    // can be applied, since its parent may not be what the envelope sees.
    let mut waiting: BTreeSet<PathBuf> = BTreeSet::new();
    // Directories the sync replaces: their children are applied again into
    // the new directory, even those that already match.
    let mut replacing: BTreeSet<PathBuf> = BTreeSet::new();
    let mut budget = MAX_ENTRIES;
    let mut created = Vec::new();
    for change in &changes {
        let relative = &change.relative;
        if relative.ancestors().any(|path| waiting.contains(path)) {
            synced.pending.push(relative.clone());
            continue;
        }
        // A name that is not UTF-8 cannot be matched against the protected
        // paths, so it is held rather than applied.
        if relative.to_str().is_none() {
            synced.held.push(relative.clone());
            waiting.insert(relative.clone());
            continue;
        }
        let target = workspace.join(relative);
        let live = state(&target)?;
        let wanted = wanted(change, upper)?;
        let replaced = relative
            .ancestors()
            .skip(1)
            .any(|path| replacing.contains(path));
        match record.get(relative) {
            Some(previous) if !holds(previous, &live) => {
                if wanted != *previous {
                    synced.conflicts.push(relative.clone());
                }
                waiting.insert(relative.clone());
                continue;
            }
            // A directory the envelope only copied up matches any record of
            // a directory; one it replaced carries a new identity.
            Some(previous) if !replaced && holds(previous, &wanted) => continue,
            None if !replaced && live == wanted && change.kind != Kind::NewDirectory => {
                record.insert(relative.clone(), wanted);
                continue;
            }
            _ => {}
        }
        // An unrecorded path the host changed since the session started,
        // or one it removed: a removal changes the parent directory, and an
        // unrecorded parent no sync wrote into was changed by the host.
        let unrecorded = !record.contains_key(relative);
        if change.kind == Kind::Directory
            || (unrecorded && changed_since(&target, since))
            || (unrecorded
                && !replaced
                && live == ABSENT
                && matches!(change.kind, Kind::File | Kind::Symlink)
                && host_removed(record, relative, workspace, since))
        {
            // A directory only reaches here when the host replaced or
            // removed it.
            synced.conflicts.push(relative.clone());
            waiting.insert(relative.clone());
            continue;
        }
        let lower_dir = live == DIRECTORY;
        // Removing or replacing a directory removes everything below it, so a
        // host edit to a path below it since the last sync is a conflict.
        if lower_dir && host_changed_below(record, relative, &target, since, &mut budget)? {
            synced.conflicts.push(relative.clone());
            waiting.insert(relative.clone());
            continue;
        }
        if denials.denies(&target) || (lower_dir && removal_denied(&target, &denials, &mut budget)?)
        {
            synced.held.push(relative.clone());
            waiting.insert(relative.clone());
            continue;
        }
        let Some(allowed) = apply else {
            if change.kind == Kind::NewDirectory {
                replacing.insert(relative.clone());
            }
            synced.applied.push(relative.clone());
            continue;
        };
        if !allowed.contains(relative) {
            synced.pending.push(relative.clone());
            waiting.insert(relative.clone());
            continue;
        }
        let installed = match apply_guarded(change, upper, workspace, &live, record, since) {
            Ok(Some(installed)) => installed,
            Ok(None) => {
                synced.conflicts.push(relative.clone());
                waiting.insert(relative.clone());
                continue;
            }
            Err(_) => {
                // A failed apply that put the live entry back records it, so
                // the next sync retries the change rather than reading the
                // status change of the move aside as a host edit.
                if state(&target).is_ok_and(|now| now == live) {
                    record.insert(relative.clone(), live);
                }
                synced.failed.push(relative.clone());
                waiting.insert(relative.clone());
                continue;
            }
        };
        if change.kind == Kind::NewDirectory {
            created.push(relative.clone());
            replacing.insert(relative.clone());
        }
        // A removed or replaced directory takes its recorded children with it;
        // the children the envelope keeps are settled again below.
        if matches!(change.kind, Kind::NewDirectory | Kind::Whiteout) {
            for path in recorded_below(record, relative) {
                record.remove(&path);
            }
        }
        // The envelope may have rewritten a file since `wanted` was read, and
        // the host may write the path once it is installed. The record keeps
        // what the copy installed, so a later host edit reads as one.
        record.insert(relative.clone(), installed.unwrap_or(wanted));
        synced.applied.push(relative.clone());
    }
    // New directories were writable while their children were applied.
    for relative in created.iter().rev() {
        let mode = upper
            .join(relative)
            .symlink_metadata()
            .map_err(|_| failed())?
            .mode()
            & 0o777;
        fs::set_permissions(workspace.join(relative), fs::Permissions::from_mode(mode))
            .map_err(|_| failed())?;
    }
    Ok(synced)
}

#[path = "workspace_overlay_session_op.rs"]
mod op;
pub(crate) use op::evaluate;

#[cfg(test)]
#[path = "workspace_overlay_session_tests.rs"]
mod tests;
