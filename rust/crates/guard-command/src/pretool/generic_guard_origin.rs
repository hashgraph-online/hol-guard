//! GSB-T121: a built-in tool never reaches Guard's own daemon.
//!
//! The daemon serves the approval center and its control routes on loopback.
//! A fetch, read or MCP tool that names one of its ports in a URL argument
//! could read a pending review or post an answer, so the call is refused
//! outright rather than reviewed: a review would offer the person a button
//! that lets the agent answer its own request. Browser drivers are refused
//! the same origin by R-SELF; this covers every other tool.
//!
//! A file tool that writes into the Guard home this call decides for is
//! refused the same way: no answer may let a tool rewrite Guard's own state.

use std::path::{Component, Path, PathBuf};

use guard_contracts::{PreToolActionTypeV1, PreToolActionV1, PreToolResultV1};

use super::super::extract::GenericSignals;
use super::super::result::generic_result;
use super::super::web_fetch::read_tool_urls;
use crate::browser_guard_origin::{current_guard_home, is_guard_origin};

#[path = "generic_shell_self.rs"]
pub(in crate::pretool) mod shell_self;

pub(super) const REASON_CODE: &str = "native_guard_control_surface";
const REASON: &str = "HOL Guard refused a tool call that reaches Guard's own approval center or \
     control routes. Answer the request in HOL Guard Desktop or the approval center yourself.";
const SHELL_REASON: &str = "HOL Guard refused a shell command that opens Guard's own approval \
     center, a HOL Guard Desktop link or a file in Guard's folder. Answer the request in HOL Guard \
     Desktop or the approval center yourself.";
const STATE_REASON_CODE: &str = "native_guard_state_write";
const STATE_REASON: &str = "HOL Guard refused a tool call that writes Guard's own state. Change \
     Guard's settings in HOL Guard Desktop or the approval center yourself.";

/// The refusal for a call whose URL arguments name Guard's daemon.
pub(super) fn refusal(
    action: &PreToolActionV1,
    signals: &GenericSignals,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> Option<PreToolResultV1> {
    if names_guard_origin(signals) {
        return Some(generic_result(action.clone(), "block", REASON_CODE, REASON));
    }
    // BPN-T067: a shell command that opens or fetches one of Guard's surfaces.
    if signals
        .command
        .as_deref()
        .is_some_and(shell_self::opens_guard_surface)
    {
        return Some(generic_result(
            action.clone(),
            "block",
            REASON_CODE,
            SHELL_REASON,
        ));
    }
    (action.action_type == PreToolActionTypeV1::FileWrite
        && writes_guard_home(signals, cwd, home_dir))
    .then(|| generic_result(action.clone(), "block", STATE_REASON_CODE, STATE_REASON))
}

/// Whether a path the call names lies in the active Guard home, as named or
/// as resolved. A relative path is read from the call's working directory;
/// without one it is left to the write review. A leading `~` is the home
/// folder, as a tool that expands it would read it.
fn writes_guard_home(signals: &GenericSignals, cwd: Option<&str>, home_dir: Option<&str>) -> bool {
    let Some(home) = current_guard_home() else {
        return false;
    };
    let mut homes = vec![normalized(&home)];
    homes.extend(std::fs::canonicalize(&home).ok());
    // A Guard home that is the home folder itself, or holds it, would turn
    // every `~` write into a state write; those stay with the write review.
    let user_home = home_dir
        .map(Path::new)
        .filter(|user| user.is_absolute() && !normalized(user).starts_with(&homes[0]));
    signals
        .path_values
        .iter()
        .filter_map(|value| {
            if value == "~" {
                return user_home.map(Path::to_path_buf);
            }
            if let Some(rest) = value.strip_prefix("~/") {
                // `~//x` is still under the user home; joining an absolute
                // rest would replace the home instead.
                let rest = rest.trim_start_matches('/');
                return user_home.map(|user| user.join(rest));
            }
            let path = Path::new(value);
            if path.is_absolute() {
                Some(path.to_path_buf())
            } else {
                cwd.map(Path::new)
                    .filter(|cwd| cwd.is_absolute())
                    .map(|cwd| cwd.join(path))
            }
        })
        .flat_map(|path| {
            let path = path.as_path();
            let named = normalized(path);
            let folded = resolved(&named);
            // The system follows a link before it applies a later `..`, so
            // the path as written is resolved too, before anything is folded.
            let written = resolved(path).map(|real| normalized(&real));
            [Some(named), folded, written]
        })
        .flatten()
        .any(|target| homes.iter().any(|home| target.starts_with(home)))
}

/// `path` with `.` and `..` folded away, without touching the disk.
fn normalized(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                folded.pop();
            }
            other => folded.push(other),
        }
    }
    folded
}

/// `path` with its nearest existing ancestor resolved, so a link to the
/// home is read as the home.
fn resolved(path: &Path) -> Option<PathBuf> {
    let mut rest = Vec::new();
    let mut ancestor = path;
    loop {
        if let Ok(real) = std::fs::canonicalize(ancestor) {
            return Some(
                rest.iter()
                    .rev()
                    .fold(real, |acc: PathBuf, part| acc.join(part)),
            );
        }
        rest.push(ancestor.components().next_back()?.as_os_str());
        ancestor = ancestor.parent()?;
    }
}

fn names_guard_origin(signals: &GenericSignals) -> bool {
    signals
        .url_values
        .iter()
        .map(String::as_str)
        .chain(read_tool_urls(signals))
        .any(is_guard_origin)
}

#[cfg(test)]
#[path = "generic_guard_origin_tests.rs"]
mod tests;
