//! The safer command a kept review names.
//!
//! In a sandboxed session a few reviews remain because the command discards
//! work. For the plain spellings of those, one other command does the same
//! job and keeps a copy. The review says so, so the agent can take that
//! command at once instead of waiting. It says so only after Guard, asked
//! about each command it would name, lets every one run without a review:
//! the same command can be held where a repository or a user's Git settings
//! start a helper program. Only the message
//! changes: the decision, its reason code, Allow once and Always allow stay,
//! and Guard runs nothing the agent did not issue.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::Call;
use crate::{CanonicalCommandV1, CommandSegmentV1};
use guard_contracts::PreToolResultV1;

/// What asking about the named commands may take. A test machine under load
/// must not decide which message a test sees.
const SUGGESTION_BUDGET: Duration = Duration::from_millis(if cfg!(test) { 30_000 } else { 250 });

/// Add the safer command to the review's message, when there is exactly one
/// to name and Guard would let it and its undo run.
pub(super) fn suggest(
    result: &mut PreToolResultV1,
    call: &Call<'_>,
    model: &CanonicalCommandV1,
    cwd: &Path,
) {
    let [segment] = model.segments.as_slice() else {
        crate::pretool::screen_trace::step("wc_entry_redirect:36");
        return;
    };
    // A wrapper, assignment or redirection is a part that would be lost in a
    // suggested command. A credential path named here would be asked about
    // again in the suggestion.
    if !model.wrapper_chain.is_empty()
        || crate::pretool::screen_trace::step("wc_entry_redirect:42") || !segment.wrapper_chain.is_empty()
        || crate::pretool::screen_trace::step("wc_entry_redirect:43") || !segment.environment_names.is_empty()
        || crate::pretool::screen_trace::step("wc_entry_redirect:44") || model.normalized_text.contains(['>', '<'])
        || crate::pretool::screen_trace::step("wc_entry_redirect:45") || super::super::credential_names::names_credential_path(model, cwd)
    {
        crate::pretool::screen_trace::step("wc_entry_redirect:47");
        return;
    }
    let Some((instead, back)) = safer(segment, &tag(&model.normalized_text, call.payload)) else {
        crate::pretool::screen_trace::step("wc_entry_redirect:50");
        return;
    };
    // The message is extra: a call with no time left goes without it.
    if super::budget::spent() {
        crate::pretool::screen_trace::step("wc_entry_redirect:54");
        return;
    }
    let deadline = Instant::now() + SUGGESTION_BUDGET;
    let deadline = super::budget::within(Some(deadline)).unwrap_or(deadline);
    if std::iter::once(instead.as_str())
        .chain(quoted(&back))
        // The message leaves the stash number to the reader.
        .all(|named| runs_without_review(call, &named.replace("{N}", "{1}"), deadline))
    {
        result.reason = format!(
            "{} To go on without waiting, run `{instead}` instead: it keeps a copy{back}",
            result.reason
        );
    }
}

/// The commands a sentence quotes in backticks.
fn quoted(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').skip(1).step_by(2)
}

/// Whether Guard, asked now about `command` in this session, lets it run
/// without a review. A check that does not finish in time answers no.
fn runs_without_review(call: &Call<'_>, command: &str, deadline: Instant) -> bool {
    // Harnesses name their shell tool differently; ask under the name this
    // session used.
    let tool = call
        .payload
        .get("tool_name")
        .or_else(|| call.payload.get("toolName"))
        .and_then(Value::as_str)
        .unwrap_or("bash");
    let decided = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        call.harness,
        call.event,
        &json!({"tool_name": tool, "tool_input": {"command": command}}),
        call.controls,
        Some(deadline),
        call.context,
        call.execution_environment,
    );
    matches!(
        decided.minimum_action.as_str(),
        "allow" | "warn" | "sandbox-required"
    )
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
