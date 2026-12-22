//! The folder an admitted command is judged from.
//!
//! A command that enters a repository beside the session's own is launched with
//! the box rooted in that repository. The hook judges it from the same folder,
//! so what the hook reads and what the box protects cannot differ.

#[cfg(unix)]
use super::workspace_admissible;
use super::Call;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The command as it was issued. A heredoc body is only here, not in the
/// parsed model.
pub(super) fn issued_text<'a>(call: &Call<'a>) -> Option<&'a str> {
    call.command_text.or_else(|| {
        call.payload
            .pointer("/tool_input/command")
            .and_then(Value::as_str)
    })
}

/// The folder the launch of this call roots its box in: `workspace`, or the
/// repository beside it that the command enters. `None` when that folder
/// cannot be told or may not hold a box, which keeps the review.
#[cfg(unix)]
pub(super) fn launch_folder(
    call: &Call<'_>,
    text: Option<&str>,
    workspace: PathBuf,
) -> Option<PathBuf> {
    // The launch reads the payload, so the folder is read from it too.
    let command = call
        .payload
        .pointer("/tool_input/command")
        .and_then(Value::as_str)
        .or(text);
    let (Some(command), Some(home)) = (command, call.context.home_dir.map(Path::new)) else {
        return Some(workspace);
    };
    let root = crate::contained_box_fit::launch_root(command, &workspace, home)?;
    if root == workspace {
        return Some(root);
    }
    let root = workspace_admissible(&root, Some(home))?;
    crate::contained_box_fit::prime(&root, Some(home));
    Some(root)
}

#[cfg(not(unix))]
pub(super) fn launch_folder(_: &Call<'_>, _: Option<&str>, workspace: PathBuf) -> Option<PathBuf> {
    Some(workspace)
}

/// The directory the command starts in: the call's own when the box is
/// rooted there, else the box's root.
pub(super) fn launch_cwd<'a>(root: &'a Path, cwd: &'a str) -> Option<&'a str> {
    if std::fs::canonicalize(cwd).ok()? == std::fs::canonicalize(root).ok()? {
        Some(cwd)
    } else {
        root.to_str()
    }
}
