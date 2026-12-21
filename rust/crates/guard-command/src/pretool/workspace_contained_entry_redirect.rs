//! The safer command a kept review names.
//!
//! In a sandboxed session a few reviews remain because the command discards
//! work. For the plain spellings of those, one other command does the same
//! job, keeps a copy and runs without a review. The review says so, so the
//! agent can take that command at once instead of waiting. Only the message
//! changes: the decision, its reason code, Allow once and Always allow stay,
//! and Guard runs nothing the agent did not issue.

use crate::{CanonicalCommandV1, CommandSegmentV1};
use guard_contracts::PreToolResultV1;

/// Add the safer command to the review's message, when there is exactly one
/// to name.
pub(super) fn suggest(result: &mut PreToolResultV1, model: &CanonicalCommandV1) {
    let [segment] = model.segments.as_slice() else {
        return;
    };
    // A wrapper, a redirection or an assignment would be lost from the
    // suggested command.
    if !model.wrapper_chain.is_empty()
        || !segment.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
        || model.normalized_text.contains(['>', '<'])
    {
        return;
    }
    if let Some((instead, restore)) = safer(segment) {
        result.reason = format!(
            "{} To go on without waiting, run `{instead}` instead: it keeps a copy, \
             and `{restore}` brings it back.",
            result.reason
        );
    }
}

/// The command to run instead, and the one that undoes it.
fn safer(segment: &CommandSegmentV1) -> Option<(String, String)> {
    let program = segment.executable.as_deref()?;
    let arguments: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    let stash = |path: Option<&str>| {
        let instead = match path {
            Some(path) => format!("git stash push -- {path}"),
            None => "git stash push --include-untracked".to_owned(),
        };
        Some((instead, "git stash pop".to_owned()))
    };
    match (program, arguments.as_slice()) {
        ("git", ["reset", "--hard"] | ["clean", "-f" | "-fd" | "-df"]) => stash(None),
        ("git", ["checkout", "--", path] | ["restore", path]) if plain_path(path) => {
            stash(Some(path))
        }
        ("rm", ["-r" | "-rf" | "-fr" | "-R", path]) if plain_path(path) => {
            let path = path.trim_end_matches('/');
            Some((
                format!("mv -n -- {path} {path}.removed"),
                format!("mv -n -- {path}.removed {path}"),
            ))
        }
        _ => None,
    }
}

/// A relative path below the directory the command runs in, spelled so it can
/// be repeated in a suggestion as it stands. No hidden part, so it never names
/// the workspace itself, its parent or a tool's own folder.
fn plain_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with(['/', '-'])
        && path
            .trim_end_matches('/')
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.'))
        && path
            .chars()
            .all(|byte| byte.is_ascii_alphanumeric() || "._-/".contains(byte))
}

#[cfg(test)]
#[path = "workspace_contained_entry_redirect_tests.rs"]
mod tests;
