//! The undo records of the Windows workspace-write box, for
//! `hol-guard undo` and the `/v1/undo` routes.
//!
//! The record of a copy-back names the workspace it changed, but it is only a
//! file. A restore therefore works in the folder the caller is in, and a
//! record for any other folder is refused.
use super::{Target, SCHEMA};
use guard_contained_process::box_layer::{self, Hold};
use guard_undo_journal::record::Origin;
use guard_undo_journal::write_ahead::{calls, BoxRecord, Kept, State};
use guard_undo_journal::{Budget, JournalError};
use serde_json::{json, Value};
use std::path::Path;

const FAILED: &str = "undo_journal_unavailable";

pub(crate) type Bound = Option<(usize, usize)>;

/// Each command is one record and one session of its own: the box keeps no
/// session name.
pub(crate) fn list(home: &Path, bound: Bound) -> Result<Value, &'static str> {
    let mut sessions = Vec::new();
    // Without a journal folder nothing was ever kept.
    if home.join(crate::windows_box::JOURNAL).exists() {
        let folder = crate::windows_box::journal(home, false).ok_or(FAILED)?;
        let mut names = calls(&folder).map_err(|_| FAILED)?;
        names.reverse();
        let (most, _) = bound.unwrap_or((usize::MAX, usize::MAX));
        for name in names.iter().take(most) {
            // A record that was not published has nothing to restore.
            if let Ok(kept) = Kept::load(&folder, name) {
                sessions.push(session(&kept.record));
            }
        }
    }
    Ok(json!({"schema": SCHEMA, "status": "ok", "sessions": sessions}))
}

fn session(record: &BoxRecord) -> Value {
    let bytes: u64 = record
        .steps
        .iter()
        .filter(|step| !step.rebuildable)
        .map(|step| match &step.before {
            State::File { len, .. } => *len,
            _ => 0,
        })
        .sum();
    let paths = record.steps.len();
    let ran = record.origin == Origin::Run;
    json!({
        "session": record.call,
        "started_at": record.created_at,
        "call_count": 1,
        "run_paths": if ran { paths } else { 0 },
        "run_bytes": if ran { bytes } else { 0 },
        "calls": [{
            "call": record.call,
            "created_at": record.created_at,
            "origin": if ran { "run" } else { "restore" },
            "paths": paths,
            "restore_paths": paths,
            "bytes": bytes,
        }],
    })
}

pub(crate) fn restore(
    home: &Path,
    target: &Target,
    cwd: Option<&Path>,
) -> Result<Value, &'static str> {
    let call = match target {
        Target::Call(call) | Target::Session(call) => call,
        Target::Path(_) => return Err("undo_path_unsupported"),
    };
    let root = cwd
        .and_then(|cwd| cwd.canonicalize().ok())
        .ok_or("undo_workspace_required")?;
    let folder = crate::windows_box::journal(home, false).ok_or("undo_not_found")?;
    let known = calls(&folder).map_err(|_| FAILED)?;
    if !known.contains(call) {
        return Err("undo_not_found");
    }
    let restored = box_layer::restore(&folder, call, &[root], &Budget::default()).map_err(
        |stopped| match (&stopped.call, &stopped.hold) {
            (Some(_), _) => "undo_partly_restored",
            (None, Hold::OtherWorkspace) => "undo_workspace_required",
            (None, Hold::Journal(JournalError::Unavailable(_))) => FAILED,
            (None, _) => "undo_not_restored",
        },
    )?;
    Ok(json!({
        "schema": SCHEMA,
        "status": "ok",
        "restored": restored.restored.len(),
        "skipped": restored.left_alone.len() + restored.rebuildable.len(),
        "undo": restored.call,
    }))
}
