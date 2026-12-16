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
/// The mark carries the installed directory's identity, `=dev:ino`, so only
/// that directory is changed, never one the host put at the name since.
const OPEN: &str = "+open";

/// A record split into what it holds without the open mark, and when the
/// mark is present, the identity of the directory the sync installed.
fn open_mark(recorded: &str) -> (&str, Option<&str>) {
    match recorded.rsplit_once(OPEN) {
        Some((rest, identity)) if identity.is_empty() || identity.starts_with('=') => {
            (rest, Some(identity.trim_start_matches('=')))
        }
        _ => (recorded, None),
    }
}

/// The identity of the live directory at `target`, not following a link.
fn identity(target: &Path) -> Option<String> {
    let metadata = target.symlink_metadata().ok()?;
    metadata
        .is_dir()
        .then(|| format!("{}:{}", metadata.dev(), metadata.ino()))
}

/// Set the mode of the directory a sync installed at `target`, only while
/// the name still opens that same directory.
fn finish_mode(target: &Path, installed: &str, mode: u32) -> Result<bool, RestrictedPytestError> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(directory) = rustix::fs::open(target, flags, Mode::empty()) else {
        return Ok(false);
    };
    let opened = rustix::fs::fstat(&directory).map_err(|_| failed())?;
    if format!("{}:{}", opened.st_dev, opened.st_ino) != installed {
        return Ok(false);
    }
    rustix::fs::fchmod(
        &directory,
        Mode::from_bits_truncate(mode as rustix::fs::RawMode),
    )
    .map_err(|_| failed())?;
    Ok(true)
}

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
#[cfg(test)]
pub(crate) fn sync(
    upper: &Path,
    workspace: &Path,
    write_denials: &[PathBuf],
    record: &mut Record,
    apply: Option<&BTreeSet<PathBuf>>,
    since: Option<u64>,
) -> Result<Synced, RestrictedPytestError> {
    let mut synced = Synced::default();
    sync_into(
        upper,
        workspace,
        write_denials,
        record,
        apply,
        since,
        &mut synced,
    )?;
    Ok(synced)
}

/// A sync into `synced`, which keeps what the sync did even when it
/// fails part way, such as an entry it moved aside and could not remove.
pub(crate) fn sync_into(
    upper: &Path,
    workspace: &Path,
    write_denials: &[PathBuf],
    record: &mut Record,
    apply: Option<&BTreeSet<PathBuf>>,
    since: Option<u64>,
    synced: &mut Synced,
) -> Result<(), RestrictedPytestError> {
    let denials = Denials::new(workspace, write_denials)?;
    let changes = changes(upper, workspace)?;
    // Paths whose subtree waits: nothing below a path that was not settled
    // can be applied, since its parent may not be what the envelope sees.
    let mut waiting: BTreeSet<PathBuf> = BTreeSet::new();
    // Directories the sync replaces: their children are applied again into
    // the new directory, even those that already match.
    let mut replacing: BTreeSet<PathBuf> = BTreeSet::new();
    let mut budget = MAX_ENTRIES;
    let mut created = Vec::new();
    // Directories whose unfinished mode this apply sets again.
    let mut retried: BTreeSet<PathBuf> = BTreeSet::new();
    let mut writes = host::Writes::new();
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
            let installed_as = recorded.and_then(|recorded| open_mark(recorded).1);
            let open = installed_as.is_some();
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
                    // One the host replaced since is the host's, so its mode
                    // stays and the path reads as a conflict.
                    if open && installed_as != identity(&target).as_deref() {
                        synced.conflicts.push(relative.clone());
                        // Nothing is written into the host's directory.
                        waiting.insert(relative.clone());
                        continue;
                    }
                    if open {
                        match apply {
                            Some(allowed) if allowed.contains(relative) => {
                                created.push(relative.clone());
                                retried.insert(relative.clone());
                            }
                            Some(_) => synced.pending.push(relative.clone()),
                            None => synced.applied.push(relative.clone()),
                        }
                    }
                    continue;
                }
                None if !replaced && live == wanted && change.kind != Kind::NewDirectory => {
                    record.insert(relative.clone(), wanted);
                    continue;
                }
                // An empty live directory where the envelope made a new one
                // proves nothing about who made it, so it takes the checks
                // below like any other replacement.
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
                    && matches!(change.kind, Kind::File | Kind::Symlink | Kind::NewDirectory)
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
            // The conflict is recorded before the removal scan, which may
            // not be able to read the tree the host changed.
            let changed_below = if lower_dir {
                host_changed_below(record, relative, &target, since, &mut budget)
            } else {
                Ok(false)
            };
            match changed_below {
                Ok(true) => {
                    synced.conflicts.push(relative.clone());
                    waiting.insert(relative.clone());
                    continue;
                }
                Ok(false) => {}
                Err(error) => break 'walk Err(error),
            }
            let removal = if lower_dir {
                removal_denied(&target, &denials, &mut budget)
            } else {
                Ok(false)
            };
            let removal = match removal {
                Ok(removal) => removal,
                Err(error) => break 'walk Err(error),
            };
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
            // noted only when the host had not changed the listing first,
            // and changed nothing in it but the names the sync wrote.
            before_write(&mut writes, record, relative, workspace, since);
            let guarded = apply_guarded(
                change,
                upper,
                workspace,
                &live,
                record,
                since,
                &mut synced.leftover,
            );
            if matches!(guarded, Ok(Some(_))) {
                after_write(&mut writes, record, relative, workspace);
            }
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
                Kind::NewDirectory => {
                    let installed = identity(&target).unwrap_or_default();
                    format!("{wanted}{OPEN}={installed}")
                }
                _ => installed.unwrap_or(wanted),
            };
            record.insert(relative.clone(), settled);
            synced.applied.push(relative.clone());
        }
        Ok(())
    };
    settle_writes(writes, record, workspace);
    // New directories were writable while their children were applied. Their
    // final mode is set even when a later path failed. The record marks each
    // until its mode is set, so a later sync retries only those, and a host's
    // own change to any other directory's mode stays.
    let mut finished = Ok(());
    for relative in created.iter().rev() {
        let target = workspace.join(relative);
        let installed = record
            .get(relative)
            .and_then(|recorded| open_mark(recorded).1)
            .unwrap_or_default()
            .to_owned();
        let set = upper
            .join(relative)
            .symlink_metadata()
            .map_err(|_| failed())
            .and_then(|metadata| finish_mode(&target, &installed, metadata.mode() & 0o777));
        match set {
            Ok(true) => {
                if let Some(recorded) = record.get_mut(relative) {
                    *recorded = open_mark(recorded).0.to_owned();
                }
                if retried.contains(relative) {
                    synced.applied.push(relative.clone());
                }
            }
            // The host replaced the directory before its mode was set: the
            // new one is the host's, and the name reads as a conflict.
            Ok(false) => synced.conflicts.push(relative.clone()),
            Err(error) => finished = Err(error),
        }
    }
    walked?;
    finished
}

#[path = "workspace_overlay_session_host.rs"]
mod host;
use host::{
    after_write, base, before_write, changed_since, host_changed_below, host_removed, settle_writes,
};

#[path = "workspace_overlay_session_apply.rs"]
mod apply;
use apply::apply_guarded;

#[path = "workspace_overlay_session_op.rs"]
mod op;
pub(crate) use op::evaluate;

#[cfg(test)]
#[path = "workspace_overlay_session_tests.rs"]
mod tests;
