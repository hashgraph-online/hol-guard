//! The safer command a kept review names.
//!
//! In a sandboxed session a few reviews remain because the command discards
//! work. For the plain spellings of those, one other command does the same
//! job, keeps a copy and runs without a review. The review says so, so the
//! agent can take that command at once instead of waiting. Only the message
//! changes: the decision, its reason code, Allow once and Always allow stay,
//! and Guard runs nothing the agent did not issue.

use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{CanonicalCommandV1, CommandSegmentV1};
use guard_contracts::PreToolResultV1;

/// Add the safer command to the review's message, when there is exactly one
/// to name.
pub(super) fn suggest(
    result: &mut PreToolResultV1,
    model: &CanonicalCommandV1,
    cwd: &Path,
    payload: &Value,
) {
    let [segment] = model.segments.as_slice() else {
        return;
    };
    // A wrapper, assignment or redirection is a part that would be lost in a
    // suggested command. A credential path named here would be asked about
    // again in the suggestion.
    if !model.wrapper_chain.is_empty()
        || !segment.wrapper_chain.is_empty()
        || !segment.environment_names.is_empty()
        || model.normalized_text.contains(['>', '<'])
        || super::super::credential_names::names_credential_path(model, cwd)
    {
        return;
    }
    if let Some((instead, back)) = safer(segment, &tag(&model.normalized_text, payload)) {
        result.reason = format!(
            "{} To go on without waiting, run `{instead}` instead: it keeps a copy{back}",
            result.reason
        );
    }
}

/// A short name for the copy one call keeps, so its restore never takes a
/// copy another call kept. A call without an id is told apart by the time.
fn tag(command: &str, payload: &Value) -> String {
    let call = ["tool_use_id", "tool_call_id", "call_id"]
        .iter()
        .find_map(|key| payload.get(key).and_then(Value::as_str))
        .map_or_else(
            || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |since| since.as_nanos())
                    .to_string()
            },
            str::to_owned,
        );
    let digest = Sha256::digest(format!("{call}\0{command}").as_bytes());
    digest
        .iter()
        .take(5)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The command to run instead, and how the copy comes back, as the rest of
/// that sentence. Every command in it is quoted in backticks. `git clean` and a
/// discard of one path have none: nothing keeps only untracked files, and a
/// stash of one path cannot be restored over what is staged beside it.
fn safer(segment: &CommandSegmentV1, tag: &str) -> Option<(String, String)> {
    let program = segment.executable.as_deref()?;
    let arguments: Vec<&str> = segment.arguments.iter().map(String::as_str).collect();
    match (program, arguments.as_slice()) {
        // Untracked files stay, as `reset --hard` leaves them. The entry is
        // found by its message in the list, so a later stash does not hide it,
        // and nothing is applied when nothing was saved.
        ("git", ["reset", "--hard"]) => Some((
            format!("git stash push -m guard-kept-{tag}"),
            format!(
                ". To bring it back, run `git stash list`, then \
                 `git stash apply --index 'stash@{{N}}'` with N from the line \
                 that says guard-kept-{tag}."
            ),
        )),
        ("rm", ["-r" | "-rf" | "-fr" | "-R", path]) if plain_path(path) => {
            let path = path.trim_end_matches('/');
            let kept = format!("{path}.removed-{tag}");
            // Without the test, `mv` onto a folder made since would move the
            // copy inside it.
            Some((
                format!("mv -- {path} {kept}"),
                format!(", and `test ! -e {path} && mv -- {kept} {path}` brings it back."),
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
