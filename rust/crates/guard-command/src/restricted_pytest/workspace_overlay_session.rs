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
    /// Entries a sync moved aside and could not remove, each beside the
    /// path whose change it made way for.
    pub(crate) leftover: Vec<PathBuf>,
}

const ABSENT: &str = "absent";
const DIRECTORY: &str = "dir";
/// Marks the record of a directory a sync created whose final mode is not
/// set yet; the next sync sets it, and no other directory's mode is changed.
const OPEN: &str = "+open";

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
    let recorded = base(recorded);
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
    // A failed path ends the walk, but the modes below are still set.
    let walked: Result<(), RestrictedPytestError> = 'walk: {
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
            let replaced = relative
                .ancestors()
                .skip(1)
                .any(|path| replacing.contains(path));
            // A check plans the children of a directory it would replace against
            // the new, empty directory: the old one is still live, and may not
            // even be a directory.
            let preview_replaced = replaced && apply.is_none();
            let live = if preview_replaced {
                ABSENT.to_owned()
            } else {
                match state(&target) {
                    Ok(live) => live,
                    Err(error) => break 'walk Err(error),
                }
            };
            let wanted = match wanted(change, upper) {
                Ok(wanted) => wanted,
                Err(error) => break 'walk Err(error),
            };
            // A child of a directory the sync replaces lands in the new, empty
            // directory, so what was recorded for the old one does not apply.
            let recorded = if replaced { None } else { record.get(relative) };
            let open = recorded.is_some_and(|recorded| recorded.ends_with(OPEN));
            let previous = recorded.map(|recorded| base(recorded).to_owned());
            match previous.as_deref() {
                // The live path already holds what the envelope wants: a sync
                // installed it but could not record it, or the host made the same
                // change. Either way nothing is lost, so the record catches up.
                Some(previous) if !holds(previous, &live) && holds(&wanted, &live) && !replaced => {
                    record.insert(relative.clone(), wanted);
                    continue;
                }
                Some(previous) if !holds(previous, &live) => {
                    if wanted != previous {
                        synced.conflicts.push(relative.clone());
                    }
                    waiting.insert(relative.clone());
                    continue;
                }
                // A directory the envelope only copied up matches any record of
                // a directory; one it replaced carries a new identity.
                Some(previous) if !replaced && holds(previous, &wanted) => {
                    // A directory a sync created and left before setting its
                    // final mode gets it now; a check names it so the
                    // launcher runs the apply that sets it.
                    if open {
                        match apply {
                            Some(_) => created.push(relative.clone()),
                            None => synced.applied.push(relative.clone()),
                        }
                    }
                    continue;
                }
                None if !replaced && live == wanted && change.kind != Kind::NewDirectory => {
                    record.insert(relative.clone(), wanted);
                    continue;
                }
                // A new directory a sync made but could not record is still
                // empty, or the host made an empty one there. Either way
                // nothing is lost, so the record catches up and the children
                // land in it as they would in the new directory.
                None if !replaced
                    && change.kind == Kind::NewDirectory
                    && live == DIRECTORY
                    && fs::read_dir(&target).is_ok_and(|mut entries| entries.next().is_none()) =>
                {
                    record.insert(relative.clone(), wanted);
                    replacing.insert(relative.clone());
                    continue;
                }
                _ => {}
            }
            // An unrecorded path the host changed since the session started,
            // or one it removed: a removal changes the parent directory, and an
            // unrecorded parent no sync wrote into was changed by the host.
            let unrecorded = !record.contains_key(relative);
            if change.kind == Kind::Directory
                || (unrecorded && !preview_replaced && changed_since(&target, since))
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
            let changed_below = if lower_dir {
                host_changed_below(record, relative, &target, since, &mut budget)
            } else {
                Ok(false)
            };
            let removal = if lower_dir {
                removal_denied(&target, &denials, &mut budget)
            } else {
                Ok(false)
            };
            let (changed_below, removal) = match (changed_below, removal) {
                (Ok(changed_below), Ok(removal)) => (changed_below, removal),
                (Err(error), _) | (_, Err(error)) => break 'walk Err(error),
            };
            if changed_below {
                synced.conflicts.push(relative.clone());
                waiting.insert(relative.clone());
                continue;
            }
            if denials.denies(&target) || removal {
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
            // A write into the parent moves its listing time on; it is
            // noted only when the host had not changed the listing first.
            let parent = relative.parent().unwrap_or(Path::new(""));
            let fresh = !host_listed(record, parent, &workspace.join(parent), since);
            let guarded = apply_guarded(
                change,
                upper,
                workspace,
                &live,
                record,
                since,
                &mut synced.leftover,
            );
            restamp(record, parent, workspace, fresh);
            let installed = match guarded {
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
            let settled = match change.kind {
                Kind::NewDirectory => format!("{wanted}{OPEN}"),
                _ => installed.unwrap_or(wanted),
            };
            record.insert(relative.clone(), settled);
            synced.applied.push(relative.clone());
        }
        Ok(())
    };
    // New directories were writable while their children were applied. Their
    // final mode is set even when a later path failed. The record marks each
    // until its mode is set, so a later sync retries only those, and a host's
    // own change to any other directory's mode stays.
    let mut finished = Ok(());
    for relative in created.iter().rev() {
        let target = workspace.join(relative);
        let set = upper
            .join(relative)
            .symlink_metadata()
            .map_err(|_| failed())
            .and_then(|metadata| {
                // The live path is still a directory, not a link the host
                // put there since.
                if !target.symlink_metadata().is_ok_and(|live| live.is_dir()) {
                    return Err(failed());
                }
                let mode = metadata.mode() & 0o777;
                fs::set_permissions(&target, fs::Permissions::from_mode(mode)).map_err(|_| failed())
            });
        match set {
            Ok(()) => {
                if let Some(recorded) = record.get_mut(relative) {
                    if let Some(settled) = recorded.strip_suffix(OPEN) {
                        *recorded = settled.to_owned();
                    }
                }
            }
            Err(error) => finished = Err(error),
        }
    }
    walked?;
    finished?;
    Ok(synced)
}

#[path = "workspace_overlay_session_host.rs"]
mod host;
use host::{base, changed_since, host_changed_below, host_listed, host_removed, restamp};

#[path = "workspace_overlay_session_apply.rs"]
mod apply;
use apply::apply_guarded;

#[path = "workspace_overlay_session_op.rs"]
mod op;
pub(crate) use op::evaluate;

#[cfg(test)]
#[path = "workspace_overlay_session_tests.rs"]
mod tests;
