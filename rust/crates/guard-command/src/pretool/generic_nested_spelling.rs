//! The decision for a command that names its project from the session folder.
//!
//! The launch runs such a command in its full spelling
//! ([`super::contained_target_steps`]), so the full spelling is what decides
//! whether it runs in the sandbox. Everything else about the decision stays
//! the issued command's own: a review is replaced only by a contained run, and
//! never when a rule that matched the issued text did not match the full one.

use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::workspace_contained::{entry, mark_contained, REASON};
use crate::pretool::{PathContext, CONTAINED_PUBLISH_REASON, CONTAINED_WORKTREE_ADD_REASON};
use guard_contracts::{NativeCommandObservationsV1, PreToolResultV1};
use serde_json::Value;

/// The review a command receives when its check ran out of time.
const TIMED_OUT: &str = "native_command_extension_evaluation_timed_out";
/// The floor under a Git command whose helpers are not proven off. The sandbox
/// contains them, whatever the floor's strength.
const GIT_FLOOR: &str = "native_git_execution_context_review";

/// The last step of the launch's projection: `text` with its project spelled
/// in full.
pub(super) fn in_full(text: &str, context: PathContext<'_>) -> Option<String> {
    crate::pretool::nested_spelling::in_full(text, context.cwd?, context.home_dir?)
}

/// What the launch runs for `command`, when that spells a project in full,
/// after the text that spelling starts from.
fn projected(command: &str, context: PathContext<'_>) -> Option<(String, String)> {
    let mut steps = super::contained_target_steps(command, context);
    let full = steps.pop()?;
    let before = steps.pop().unwrap_or_else(|| command.to_owned());
    (in_full(&before, context).as_ref() == Some(&full)).then_some((before, full))
}

/// Whether the shell reads the folders in `command`, and in `before`, where
/// the full spelling puts them. A bare `cd app` follows `CDPATH` first, and
/// `~` is the shell's own home folder, which may not be the one Guard knows.
fn read_where_spelled(command: &str, before: &str, context: PathContext<'_>) -> bool {
    let tilde = command.contains('~') || before.contains('~');
    (context.shell_home_matches || !tilde)
        && (context.cdpath_unset || !crate::pretool::nested_spelling::searched(before))
}

/// Settle a review of a command the launch spells differently, asking
/// `evaluate` about the full spelling. `false` when the command has no other
/// spelling and is judged as it stands.
pub(super) fn settle(
    result: &mut PreToolResultV1,
    command: Option<&str>,
    payload: &Value,
    context: PathContext<'_>,
    controls: Option<&CompiledNativeCommandControls>,
    evaluate: impl FnOnce(&Value) -> PreToolResultV1,
) -> bool {
    let Some(command) = command else {
        return false;
    };
    if matches!(result.minimum_action.as_str(), "allow" | "sandbox-required") {
        return false;
    }
    let Some((before, full)) = projected(command, context) else {
        return false;
    };
    let reviewed = result.minimum_action == "review" || result.reason_code == GIT_FLOOR;
    if controls.is_none() || !reviewed || !read_where_spelled(command, &before, context) {
        return true;
    }
    // The text as written is judged as well, and it must lead to the same
    // project: it may name a file the text here no longer shows.
    let Some(_written) = entry::judge_written_as(|text| {
        projected(text, context)
            .filter(|(before, _)| read_where_spelled(text, before, context))
            .map(|(_, full)| full)
    }) else {
        return true;
    };
    let asked = super::payload_with_command(payload, command, &full);
    if asked == *payload {
        return true;
    }
    let judged = evaluate(&asked);
    let unfinished = result.reason_code == TIMED_OUT;
    if judged.reason_code == REASON
        && judged.reason != CONTAINED_PUBLISH_REASON
        && judged.reason != CONTAINED_WORKTREE_ADD_REASON
        && (unfinished || every_match_kept(result, &judged))
    {
        mark_contained(result);
        result.reason = if unfinished {
            crate::contained_entry::UNFINISHED_ENTRY_REASON.into()
        } else {
            judged.reason
        };
    }
    true
}

/// Whether every rule and permission that matched `issued` matched `full`.
fn every_match_kept(issued: &PreToolResultV1, full: &PreToolResultV1) -> bool {
    let names = |batch: &NativeCommandObservationsV1| -> Vec<(String, String)> {
        let rules = batch.observations.iter();
        let rules = rules.map(|row| (row.extension_id.clone(), row.rule_id.clone()));
        let permissions = batch.permission_observations.iter();
        rules
            .chain(permissions.map(|row| (row.extension_id.clone(), row.permission_id.clone())))
            .collect()
    };
    let Some(issued) = issued.command_extensions.as_ref() else {
        return true;
    };
    full.command_extensions.as_ref().is_some_and(|full| {
        let full = names(full);
        names(issued).iter().all(|name| full.contains(name))
    })
}
