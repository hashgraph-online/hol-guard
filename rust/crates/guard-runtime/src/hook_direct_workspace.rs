//! The daemon's workspace rules for a hook, repeated where the resident
//! answers it directly. Wherever the daemon would take a path this cannot
//! reproduce exactly, the hook defers.

use super::HookDirectDefer;
use crate::guard_paths::{self, PathError};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

/// The daemon's workspace choice: an `exec_command` workdir, then the payload
/// `cwd`, then the `workspace` query parameter. A `cwd` or query naming a
/// temporary root is skipped and the next one decides, as in the daemon. A
/// present workdir the daemon cannot use rejects its workspace instead, which
/// leaves the daemon without one, so that defers.
pub(super) fn workspace_candidate(
    payload: &Map<String, Value>,
    workspace_query: Option<&str>,
    home_dir: &str,
) -> Result<Option<String>, HookDirectDefer> {
    if let Some(workdir) = exec_command_workdir(payload, home_dir)? {
        return Ok(Some(workdir));
    }
    if let Some(cwd) = normalized_workspace(payload.get("cwd").and_then(Value::as_str), home_dir)? {
        return Ok(Some(cwd));
    }
    normalized_workspace(workspace_query, home_dir)
}

fn exec_command_workdir(
    payload: &Map<String, Value>,
    home_dir: &str,
) -> Result<Option<String>, HookDirectDefer> {
    let Some(tool_name) = payload.get("tool_name").and_then(Value::as_str) else {
        return Ok(None);
    };
    if !python_strip(tool_name)?.is_some_and(|name| name.eq_ignore_ascii_case("exec_command")) {
        return Ok(None);
    }
    let Some(workdir) = payload
        .get("tool_input")
        .and_then(Value::as_object)
        .and_then(|tool_input| tool_input.get("workdir"))
    else {
        return Ok(None);
    };
    // A workdir that is present but unusable rejects the daemon's workspace.
    let workdir = workdir.as_str().ok_or(HookDirectDefer::WorkspaceInvalid)?;
    let stripped = python_strip(workdir)?.ok_or(HookDirectDefer::WorkspaceInvalid)?;
    if is_null_sentinel(stripped) {
        return Err(HookDirectDefer::WorkspaceInvalid);
    }
    let candidate = normpath(&expanduser(stripped, home_dir)?)?;
    if is_temporary_root(&candidate)? {
        return Err(HookDirectDefer::WorkspaceInvalid);
    }
    Ok(Some(candidate))
}

pub(super) fn normalized_workspace(
    value: Option<&str>,
    home_dir: &str,
) -> Result<Option<String>, HookDirectDefer> {
    let Some(value) = value else {
        return Ok(None);
    };
    let Some(stripped) = python_strip(value)? else {
        return Ok(None);
    };
    if is_null_sentinel(stripped) {
        return Ok(None);
    }
    let mut candidate = expanduser(stripped, home_dir)?;
    // Callers still send `<dir>/None` as the "no workspace" sentinel. This is
    // `os.path.dirname`, which keeps a head made only of separators. It splits
    // on a backslash as well where `ntpath` does, so a Windows caller sending
    // `C:\proj\None` drops the same component the daemon drops.
    if candidate == "None" {
        return Ok(None);
    }
    if let Some(head) = candidate
        .strip_suffix("None")
        .filter(|head| head.ends_with(guard_paths::is_separator))
    {
        let trimmed = head.trim_end_matches(guard_paths::is_separator);
        candidate = if trimmed.is_empty() { head } else { trimmed }.to_owned();
    }
    let candidate = normpath(&candidate)?;
    // The daemon skips a temporary root, so the next candidate decides.
    if is_temporary_root(&candidate)? {
        return Ok(None);
    }
    Ok(Some(candidate))
}

fn is_null_sentinel(value: &str) -> bool {
    value.eq_ignore_ascii_case("none") || value.eq_ignore_ascii_case("null")
}

/// The shared path helpers, reported as a hook that defers rather than a
/// path the caller can retry.
fn deferred(_error: PathError) -> HookDirectDefer {
    HookDirectDefer::WorkspaceInvalid
}

pub(super) fn python_strip(value: &str) -> Result<Option<&str>, HookDirectDefer> {
    guard_paths::python_strip(value).map_err(deferred)
}

pub(super) fn expanduser(value: &str, home_dir: &str) -> Result<String, HookDirectDefer> {
    guard_paths::expanduser(value, home_dir).map_err(deferred)
}

pub(super) fn normpath(value: &str) -> Result<String, HookDirectDefer> {
    guard_paths::normpath(value).map_err(deferred)
}

fn is_temporary_root(candidate: &str) -> Result<bool, HookDirectDefer> {
    guard_paths::is_temporary_root(candidate).map_err(deferred)
}

/// The realpath the daemon validates, which is what the publisher settled.
pub(super) fn settled_directory(candidate: &str) -> Result<String, HookDirectDefer> {
    let resolved = std::fs::canonicalize(Path::new(candidate))
        .map_err(|_| HookDirectDefer::WorkspaceInvalid)?;
    if !resolved.is_dir() {
        return Err(HookDirectDefer::WorkspaceInvalid);
    }
    realpath_spelling(Path::new(candidate), resolved)
        .into_os_string()
        .into_string()
        .map_err(|_| HookDirectDefer::WorkspaceInvalid)
}

/// The text Python's `os.path.realpath` gives for a path `canonicalize`
/// resolved. On Windows `canonicalize` keeps the `\\?\` prefix that
/// `GetFinalPathNameByHandle` adds and realpath drops it, so the lane settles
/// the same text the daemon judges: a drive path `\\?\C:\x` is `C:\x`. Other
/// platforms spell both the same way.
#[cfg(windows)]
pub(crate) fn realpath_spelling(original: &Path, resolved: PathBuf) -> PathBuf {
    match (original.to_str(), resolved.to_str()) {
        (Some(original), Some(resolved)) => PathBuf::from(strip_generated_extended_prefix(
            original,
            resolved.to_owned(),
        )),
        _ => resolved,
    }
}

#[cfg(not(windows))]
pub(crate) fn realpath_spelling(_original: &Path, resolved: PathBuf) -> PathBuf {
    resolved
}

/// Drops a `\\?\` prefix `canonicalize` generated: `\\?\C:\x` becomes `C:\x`
/// and `\\?\UNC\server\share` becomes `\\server\share`. A prefix the caller
/// spelled is kept, as realpath keeps it, and so is one whose plain spelling
/// would name another directory (see `reads_the_same_without_prefix`), where
/// realpath also falls back to the prefixed path.
#[cfg(any(windows, test))]
fn strip_generated_extended_prefix(original: &str, mut resolved: String) -> String {
    if original.starts_with("\\\\?\\") {
        return resolved;
    }
    let (prefix_len, replacement) = if resolved.starts_with("\\\\?\\UNC\\") {
        (8, "\\\\")
    } else if resolved.starts_with("\\\\?\\") {
        (4, "")
    } else {
        return resolved;
    };
    let rest = &resolved[prefix_len..];
    // Only a drive or a share spells the same without the prefix; a volume
    // GUID path has no plain spelling.
    let names_a_drive_or_share = !replacement.is_empty()
        || matches!(rest.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic());
    let plain_len = rest.encode_utf16().count() + replacement.len();
    if !names_a_drive_or_share
        || plain_len >= WINDOWS_MAX_PATH
        || !reads_the_same_without_prefix(rest)
    {
        return resolved;
    }
    resolved.replace_range(..prefix_len, replacement);
    resolved
}

/// The longest plain path Win32 opens, counting UTF-16 units and the
/// terminating NUL.
#[cfg(any(windows, test))]
const WINDOWS_MAX_PATH: usize = 260;

/// A prefixed path is read literally, but a plain one goes through Win32 path
/// normalization: a trailing dot or space is dropped from a name and a device
/// name such as `NUL` or `COM1` (with or without an extension) opens the
/// device. Stripping the prefix from such a path would name another directory.
#[cfg(any(windows, test))]
fn reads_the_same_without_prefix(rest: &str) -> bool {
    rest.split('\\')
        .filter(|name| !name.is_empty() && !name.ends_with(':'))
        .all(|name| {
            if name.ends_with('.') || name.ends_with(' ') {
                return false;
            }
            let stem = name.split('.').next().unwrap_or(name).trim_end();
            let stem = stem.as_bytes();
            let device = [&b"CON"[..], b"PRN", b"AUX", b"NUL"]
                .iter()
                .any(|device| stem.eq_ignore_ascii_case(device))
                || (stem.len() == 4
                    && (stem[..3].eq_ignore_ascii_case(b"COM")
                        || stem[..3].eq_ignore_ascii_case(b"LPT"))
                    && matches!(stem[3], b'1'..=b'9'));
            !device
        })
}

#[cfg(test)]
#[path = "hook_direct_workspace_prefix_tests.rs"]
mod prefix_tests;

#[cfg(all(test, unix))]
#[path = "hook_direct_workspace_tests.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "hook_direct_workspace_windows_tests.rs"]
mod windows_tests;
