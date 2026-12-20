//! Claude Code's `EnterWorktree` tool, which Qoder serves under the same name
//! and input, does one of two things. Given `name`, it creates a worktree with
//! `git worktree add`, which runs the repository's checkout hooks and any
//! `WorktreeCreate` hook in the settings, so that call keeps the review.
//! Given only `path`, it moves the session into a worktree that already
//! exists: it runs nothing, writes nothing, and every tool the agent then
//! calls there reaches Guard on its own.
//!
//! Only that second form is admitted, and only when the path is an existing
//! git working tree that is not the home folder itself, not inside a hidden
//! folder of the home folder, and not in a sensitive location. The host
//! accepts only a worktree its repository lists; Guard does not rely on that
//! and checks the folder itself.

use std::path::{Component, Path, PathBuf};

use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1, PreToolResultV1};
use serde_json::Value;

use super::agent_metadata;
use super::extract::GenericSignals;
use super::result::{generic_action, generic_result};
use crate::pretool::regular_file::read_small_regular_no_follow;

pub(super) const REASON_CODE: &str = "native_enter_existing_worktree";

/// The longest worktree path admitted.
const MAX_PATH_BYTES: usize = 4096;
/// The largest `.git` file a linked worktree holds: one `gitdir:` line.
const MAX_GIT_FILE_BYTES: u64 = 4096;

pub(super) fn evaluate(
    harness: &str,
    event: &str,
    payload: &Value,
    signals: &GenericSignals,
    home_dir: Option<&str>,
    cwd: Option<&str>,
) -> Option<PreToolResultV1> {
    if !matches!(harness, "claude-code" | "qoder")
        || event != "PreToolUse"
        || signals.tool_name.as_deref() != Some("EnterWorktree")
        || signals.command.is_some()
        || signals.package_present
        || signals.sensitive_target
    {
        return None;
    }
    let root = payload.as_object()?;
    if root.get("tool_name").and_then(Value::as_str) != Some("EnterWorktree")
        || !agent_metadata::host_envelope_only(root)
    {
        return None;
    }
    let input = root.get("tool_input")?.as_object()?;
    let aliases_agree = ["toolInput", "arguments"].iter().all(|alias| {
        root.get(*alias)
            .is_none_or(|value| value.as_object() == Some(input))
    });
    if !aliases_agree || input.len() != 1 {
        return None;
    }
    let path = input.get("path")?.as_str()?;
    if !existing_worktree(path, home_dir, cwd) {
        return None;
    }
    Some(generic_result(
        generic_action(
            harness,
            event,
            PreToolActionTypeV1::FileRead,
            PreToolOperationV1::Read,
            true,
            false,
        ),
        "allow",
        REASON_CODE,
        "The Rust authority verified that this call only moves the session into an existing git worktree; it runs and writes nothing, and every later tool call is checked on its own.",
    ))
}

/// Whether `path` names an existing git working tree outside the home
/// folder's hidden folders and the sensitive locations.
fn existing_worktree(path: &str, home_dir: Option<&str>, cwd: Option<&str>) -> bool {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || path.chars().any(char::is_control)
        || path.starts_with('~')
    {
        return false;
    }
    let candidate = Path::new(path);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        match cwd.map(Path::new).filter(|cwd| cwd.is_absolute()) {
            Some(cwd) => cwd.join(candidate),
            None => return false,
        }
    };
    let Ok(target) = std::fs::canonicalize(&joined) else {
        return false;
    };
    target.is_dir()
        && has_git_marker(&target)
        && !in_hidden_home_folder(&target, home_dir)
        && guard_secure_fs::sensitive_path_family(&target).is_none()
        && !guard_secure_fs::credential_named_path(&target)
        && !guard_secure_fs::credential_directory_path(&target)
}

/// A main checkout holds a `.git` folder with a `HEAD`; a linked worktree
/// holds a short `.git` file that points at its folder in the main
/// repository. A link in either place is not followed. The pointer is opened
/// without following a link or waiting on a pipe, and its size is checked on
/// the opened file, so a swap after the metadata check reads nothing else.
fn has_git_marker(target: &Path) -> bool {
    let marker = target.join(".git");
    let Ok(metadata) = std::fs::symlink_metadata(&marker) else {
        return false;
    };
    if metadata.is_dir() {
        return std::fs::symlink_metadata(marker.join("HEAD")).is_ok_and(|head| head.is_file());
    }
    metadata.is_file()
        && read_small_regular_no_follow(&marker, MAX_GIT_FILE_BYTES).is_ok_and(|text| {
            text.lines().count() == 1
                && text
                    .strip_prefix("gitdir: ")
                    .is_some_and(|target| !target.trim().is_empty())
        })
}

/// The home folder itself, or anything below a hidden folder of it.
fn in_hidden_home_folder(target: &Path, home_dir: Option<&str>) -> bool {
    let Some(home) = home_dir.and_then(|home| std::fs::canonicalize(home).ok()) else {
        return true;
    };
    let Ok(rest) = target.strip_prefix(&home) else {
        return false;
    };
    let first: Option<PathBuf> = rest.components().next().map(|component| match component {
        Component::Normal(name) => PathBuf::from(name),
        _ => PathBuf::new(),
    });
    first.is_none_or(|name| name.to_string_lossy().starts_with('.') || name.as_os_str().is_empty())
}

#[cfg(test)]
#[path = "generic_enter_worktree_tests.rs"]
mod tests;
