//! The undo journal under a harness's own file tools (GSR-T061, GSR-T062).
//!
//! A write by a built-in tool such as `Write`, `Edit` or `apply_patch` runs
//! in the harness process, not in a box, so the box's journal never sees it.
//! When the hook lets one of these writes through, this module keeps the
//! prior state of the paths it names inside the workspace before the hook
//! answers, so `hol-guard undo` can bring them back.
//!
//! The journal is a net under an allowed write. It is never the reason a
//! write is allowed: the decision is already made when this runs, and a
//! journal that cannot be kept (no session, no space, a path that is not
//! inside the workspace) leaves that decision as it was.

use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use guard_undo_journal::capture::{keep_named, Depth, Named};
use guard_undo_journal::record::Origin;
use guard_undo_journal::retention::{prepare, Retention};
use guard_undo_journal::store::Journal;
use guard_undo_journal::Budget;
use serde_json::{Map, Value};

/// The built-in tools whose arguments name the files they write.
const WRITE_TOOLS: [&str; 11] = [
    "Write",
    "Edit",
    "MultiEdit",
    "NotebookEdit",
    "write",
    "edit",
    "write_file",
    "edit_file",
    "replace",
    "create_file",
    "apply_patch",
];
/// The argument objects a hook payload may carry a tool's input in.
const INPUT_KEYS: [&str; 3] = ["tool_input", "toolInput", "arguments"];
/// The argument fields that name one file.
const PATH_KEYS: [&str; 5] = [
    "file_path",
    "path",
    "notebook_path",
    "filePath",
    "target_file",
];
/// The argument fields that carry an `apply_patch` body.
const PATCH_KEYS: [&str; 3] = ["command", "input", "_input"];
const PATCH_HEADERS: [&str; 4] = [
    "*** Add File: ",
    "*** Update File: ",
    "*** Delete File: ",
    "*** Move to: ",
];
/// The most paths one call keeps. A call naming more is left unjournaled.
const MAX_PATHS: usize = 256;
/// The least time a hook must have left for the journal to start. Capture
/// copies files and waits on the journal's lock, neither of which watches the
/// clock, so a hook that is nearly out of time answers without it and the
/// write goes unjournaled, as one the daemon path answers does.
const MIN_BUDGET: std::time::Duration = std::time::Duration::from_millis(150);
/// How long one sweep of the journal stands for the writes after it.
const PREPARE_EVERY: std::time::Duration = std::time::Duration::from_secs(600);
/// The file in the Guard home whose age says when the journal was last swept.
const PREPARED_STAMP: &str = "native-write-journal.swept";
/// The journal key of a call that carries no session.
const FALLBACK_SESSION: &str = "native-tool";

/// The paths a built-in write tool call names, as spelled. Empty for any
/// other tool.
pub(crate) fn named_paths(payload: &Map<String, Value>) -> Vec<String> {
    let Some(tool) = payload.get("tool_name").and_then(Value::as_str) else {
        return Vec::new();
    };
    if !WRITE_TOOLS.contains(&tool) {
        return Vec::new();
    }
    let mut paths = Vec::new();
    for input in INPUT_KEYS
        .iter()
        .filter_map(|key| payload.get(*key).and_then(Value::as_object))
    {
        for key in PATH_KEYS {
            if let Some(path) = input.get(key).and_then(Value::as_str) {
                if !path.is_empty() && !path.contains('\0') {
                    paths.push(path.to_owned());
                }
            }
        }
        // Oh My Pi's `edit` may carry only a hashline patch, whose headers name the files.
        if tool == "edit" {
            if let Some(body) = input.get("input").and_then(Value::as_str) {
                paths.extend(
                    guard_command::pretool::edit_file_paths(body)
                        .into_iter()
                        .filter(|path| !path.is_empty() && !path.contains('\0')),
                );
            }
        }
        if tool == "apply_patch" {
            for key in PATCH_KEYS {
                if let Some(body) = input.get(key).and_then(Value::as_str) {
                    paths.extend(patch_paths(body));
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// The files an `apply_patch` body adds, updates, deletes or moves to.
fn patch_paths(body: &str) -> Vec<String> {
    body.lines()
        .filter_map(|line| {
            PATCH_HEADERS
                .iter()
                .find_map(|header| line.strip_prefix(header))
        })
        .map(|path| path.trim().to_owned())
        .filter(|path| !path.is_empty() && !path.contains('\0'))
        .collect()
}

/// `path` with `.` and `..` settled by spelling, joined to `base` when it is
/// relative. The journal's no-follow walk then meets any link on the way.
fn settled(base: &Path, path: &str) -> PathBuf {
    let joined = base.join(path);
    let mut out = PathBuf::new();
    for component in joined.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Each path in `paths` that lies inside `workspace`, relative to the
/// workspace's resolved root, as the journal names a path. A path outside
/// the workspace is not the workspace's to undo, and the workspace itself is
/// never named.
pub(crate) fn inside_workspace(
    workspace: &Path,
    cwd: Option<&Path>,
    paths: &[String],
) -> Vec<Vec<u8>> {
    let resolved = std::fs::canonicalize(workspace).ok();
    let base = cwd.unwrap_or(workspace);
    let mut kept = Vec::new();
    for path in paths {
        let target = settled(base, path);
        let relative = resolved
            .as_deref()
            .and_then(|root| target.strip_prefix(root).ok())
            .or_else(|| target.strip_prefix(workspace).ok());
        let Some(relative) = relative else {
            continue;
        };
        if relative.as_os_str().is_empty() {
            continue;
        }
        let bytes = relative.as_os_str().as_bytes().to_vec();
        if !kept.contains(&bytes) {
            kept.push(bytes);
        }
    }
    kept
}

/// Keeps the prior state of every workspace path an allowed built-in write
/// names, in one record, before the write happens. Returns whether a record
/// was kept. Any failure leaves the call's decision as it was, and a hook with
/// under [`MIN_BUDGET`] left before `deadline` keeps nothing.
pub(crate) fn keep(
    guard_home: &Path,
    workspace: &Path,
    payload: &Map<String, Value>,
    deadline: std::time::Instant,
) -> bool {
    let has_time = || deadline.saturating_duration_since(std::time::Instant::now()) >= MIN_BUDGET;
    let paths = named_paths(payload);
    if paths.is_empty() || paths.len() > MAX_PATHS || !has_time() {
        return false;
    }
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|cwd| Path::new(cwd).is_absolute())
        .map(PathBuf::from);
    let named: Vec<Named> = inside_workspace(workspace, cwd.as_deref(), &paths)
        .into_iter()
        .map(|path| Named {
            path,
            depth: Depth::Entry,
        })
        .collect();
    if named.is_empty() {
        return false;
    }
    let session = ["session_id", "sessionId"]
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_str))
        .map(str::trim)
        .filter(|session| !session.is_empty())
        .unwrap_or(FALLBACK_SESSION);
    kept(guard_home, workspace, session, &named, &has_time).unwrap_or(false)
}

/// Readies the journal the way a contained run does, but at most once in
/// [`PREPARE_EVERY`]. Expiry reads every record the journal holds, and an
/// agent makes many file writes a minute under a hook deadline of a few
/// hundred milliseconds. The disk-space check this skips runs at the next
/// sweep, and the journal's own budget still bounds each record.
fn prepare_throttled(
    guard_home: &Path,
    journal: &Journal,
) -> Result<(), guard_undo_journal::JournalError> {
    let stamp = guard_home.join(PREPARED_STAMP);
    let fresh = std::fs::metadata(&stamp)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age < PREPARE_EVERY);
    if fresh {
        return Ok(());
    }
    prepare(journal, Retention::default())?;
    // A stamp that cannot be written only means the next write sweeps again.
    let _ = std::fs::write(&stamp, b"");
    Ok(())
}

fn kept(
    guard_home: &Path,
    workspace: &Path,
    session: &str,
    named: &[Named],
    has_time: &dyn Fn() -> bool,
) -> Result<bool, guard_undo_journal::JournalError> {
    let journal = Journal::open(guard_home)?;
    prepare_throttled(guard_home, &journal)?;
    // The sweep can be the slow step; copying files comes next.
    if !has_time() {
        return Ok(false);
    }
    let _pin = journal.pin()?;
    let mut writer = journal.begin(session, workspace, Origin::Run)?;
    // The hook waits on this copy, so it gets less time than a contained run.
    let budget = Budget {
        time: std::time::Duration::from_secs(3),
        ..Budget::default()
    };
    keep_named(&mut writer, named, budget)?;
    Ok(writer.commit()?.is_some())
}

#[cfg(test)]
#[path = "native_write_journal_tests.rs"]
mod tests;
