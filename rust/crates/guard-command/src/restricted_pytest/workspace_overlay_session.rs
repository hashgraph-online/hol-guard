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

/// Whether the host changed any recorded path below `relative` since a sync
/// settled it. Removing or replacing the directory would discard that edit.
fn host_changed_below(
    record: &Record,
    relative: &Path,
    workspace: &Path,
) -> Result<bool, RestrictedPytestError> {
    for path in recorded_below(record, relative) {
        if !holds(&record[&path], &state(&workspace.join(&path))?) {
            return Ok(true);
        }
    }
    Ok(false)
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
) -> Result<Synced, RestrictedPytestError> {
    let denials = Denials::new(workspace, write_denials)?;
    let changes = changes(upper, workspace)?;
    let mut synced = Synced::default();
    // Paths whose subtree waits: nothing below a path that was not settled
    // can be applied, since its parent may not be what the envelope sees.
    let mut waiting: Vec<PathBuf> = Vec::new();
    let mut budget = MAX_ENTRIES;
    let mut created = Vec::new();
    for change in &changes {
        let relative = &change.relative;
        if waiting.iter().any(|path| relative.starts_with(path)) {
            continue;
        }
        let target = workspace.join(relative);
        let live = state(&target)?;
        let wanted = wanted(change, upper)?;
        match record.get(relative) {
            Some(previous) if !holds(previous, &live) => {
                if wanted != *previous {
                    synced.conflicts.push(relative.clone());
                }
                waiting.push(relative.clone());
                continue;
            }
            // A directory the envelope only copied up matches any record of
            // a directory; one it replaced carries a new identity.
            Some(previous) if holds(previous, &wanted) => continue,
            None if live == wanted && change.kind != Kind::NewDirectory => {
                record.insert(relative.clone(), wanted);
                continue;
            }
            _ => {}
        }
        if change.kind == Kind::Directory {
            // Only reached when the host replaced or removed the directory.
            synced.conflicts.push(relative.clone());
            waiting.push(relative.clone());
            continue;
        }
        let lower_dir = live == DIRECTORY;
        // Removing or replacing a directory removes everything below it, so a
        // host edit to a path below it since the last sync is a conflict.
        if lower_dir && host_changed_below(record, relative, workspace)? {
            synced.conflicts.push(relative.clone());
            waiting.push(relative.clone());
            continue;
        }
        if denials.denies(&target) || (lower_dir && removal_denied(&target, &denials, &mut budget)?)
        {
            synced.held.push(relative.clone());
            waiting.push(relative.clone());
            continue;
        }
        let Some(allowed) = apply else {
            synced.applied.push(relative.clone());
            continue;
        };
        if !allowed.contains(relative) {
            waiting.push(relative.clone());
            continue;
        }
        if apply_change(change, upper, workspace).is_err() {
            synced.failed.push(relative.clone());
            waiting.push(relative.clone());
            continue;
        }
        if change.kind == Kind::NewDirectory {
            created.push(relative.clone());
        }
        // A removed or replaced directory takes its recorded children with it;
        // the children the envelope keeps are settled again below.
        if matches!(change.kind, Kind::NewDirectory | Kind::Whiteout) {
            for path in recorded_below(record, relative) {
                record.remove(&path);
            }
        }
        record.insert(relative.clone(), wanted);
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

/// The native operation `sync_session_overlay`. Without `apply` it checks and
/// returns the paths it would apply; with `apply` it applies those of them
/// that still pass. The record is read from and written back to `record`, a
/// file outside the workspace and the upper layer.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    workspace: PathBuf,
    upper: PathBuf,
    write_denials: Vec<PathBuf>,
    record: PathBuf,
    #[serde(default)]
    apply: Option<BTreeSet<PathBuf>>,
    /// Added to every request by the Python bridge; unused here.
    #[serde(default, rename = "search_path")]
    _search_path: String,
}

fn read_record(path: &Path) -> Result<Record, RestrictedPytestError> {
    match crate::pretool::regular_file::open_regular(path) {
        Ok(file) => serde_json::from_reader(file).map_err(|_| failed()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Record::new()),
        Err(_) => Err(failed()),
    }
}

/// Replace the record through a fresh sibling, so a crash leaves the old one.
fn write_record(path: &Path, record: &Record) -> Result<(), RestrictedPytestError> {
    let text = serde_json::to_vec(record).map_err(|_| failed())?;
    let staging = stage(path, |staging| {
        use std::io::Write;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(staging)?;
        file.write_all(&text).and_then(|()| file.sync_all())
    })?;
    fs::rename(&staging, path).map_err(|_| {
        let _ = fs::remove_file(&staging);
        failed()
    })
}

fn paths(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect()
}

pub(crate) fn evaluate(operation: &str, input: &serde_json::Value) -> Option<serde_json::Value> {
    if operation != "sync_session_overlay" {
        return None;
    }
    let result = serde_json::from_value::<Input>(input.clone())
        .map_err(|_| invalid())
        .and_then(|input| {
            let apart = |path: &Path| {
                path.is_absolute()
                    && !path.starts_with(&input.workspace)
                    && !input.workspace.starts_with(path)
            };
            if !input.workspace.is_absolute()
                || !apart(&input.upper)
                || !apart(&input.record)
                || input.record.starts_with(&input.upper)
            {
                return Err(invalid());
            }
            let mut record = read_record(&input.record)?;
            let synced = sync(
                &input.upper,
                &input.workspace,
                &input.write_denials,
                &mut record,
                input.apply.as_ref(),
            )?;
            write_record(&input.record, &record)?;
            Ok(synced)
        });
    Some(match result {
        Ok(synced) => serde_json::json!({"value": {
            "applied": paths(&synced.applied),
            "held": paths(&synced.held),
            "conflicts": paths(&synced.conflicts),
            "failed": paths(&synced.failed),
        }}),
        Err(error) => crate::restricted_command::error_reply(error),
    })
}

#[cfg(test)]
#[path = "workspace_overlay_session_tests.rs"]
mod tests;
