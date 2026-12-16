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

/// The state the live path will hold once `change` is applied.
fn wanted(change: &Change, upper: &Path) -> Result<String, RestrictedPytestError> {
    match change.kind {
        Kind::Whiteout => Ok(ABSENT.to_owned()),
        Kind::Directory | Kind::NewDirectory => Ok(DIRECTORY.to_owned()),
        Kind::File | Kind::Symlink => state(&upper.join(&change.relative)),
    }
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
            Some(previous) if *previous != live => {
                if wanted != *previous {
                    synced.conflicts.push(relative.clone());
                }
                waiting.push(relative.clone());
                continue;
            }
            Some(previous) if *previous == wanted => continue,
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
