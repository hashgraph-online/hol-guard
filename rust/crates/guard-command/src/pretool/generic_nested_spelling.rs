//! The decision for a command that names its project from the session folder.
//!
//! The launch runs such a command in its full spelling
//! ([`super::contained_target_steps`]), so the full spelling is what decides
//! whether it runs in the sandbox. Everything else about the decision stays
//! the issued command's own: a review is replaced only by a contained run, and
//! never when a rule that matched the issued text did not match the full one.

use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::workspace_contained::{entry, mark_contained, OUTSIDE_ROOTS_REASON, REASON};
use crate::pretool::{PathContext, CONTAINED_PUBLISH_REASON, CONTAINED_WORKTREE_ADD_REASON};
use guard_contracts::{NativeCommandObservationsV1, PreToolResultV1};
use serde_json::Value;

/// The review a command receives when its check ran out of time.
const TIMED_OUT: &str = "native_command_extension_evaluation_timed_out";
/// The review of a command no rule says more about.
const PLAIN_REVIEW: &str = "native_command_review_required";
/// The floor under a Git command whose helpers are not proven off. The sandbox
/// contains them, whatever the floor's strength.
const GIT_FLOOR: &str = "native_git_execution_context_review";

/// The last step of the launch's projection: `text` with the script it runs
/// from the home folder, and then its project, spelled in full.
pub(super) fn in_full(text: &str, context: PathContext<'_>) -> Option<String> {
    let home = context.home_dir?;
    let script = crate::pretool::home_script_spelling::in_full(text, home);
    let text = script.as_deref().unwrap_or(text);
    crate::pretool::nested_spelling::in_full(text, context.cwd?, home).or(script)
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
/// `~` and `$HOME` are the shell's own home folder, which may not be the one Guard knows.
fn read_where_spelled(command: &str, before: &str, context: PathContext<'_>) -> bool {
    use crate::pretool::home_script_spelling::reads_home;
    (context.shell_home_matches || !(reads_home(command) || reads_home(before)))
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
    } else if judged.minimum_action == "review"
        && judged.reason_code == OUTSIDE_ROOTS_REASON
        && result.reason_code == PLAIN_REVIEW
    {
        // The program stands where the box cannot reach, however it is named:
        // the review says so, and can offer to connect it.
        result.reason_code = judged.reason_code;
        result.reason = judged.reason;
    }
    true
}

/// Whether the rules say no more about `issued` than about `full`, each judged
/// as it stands. A command with a redirect is reviewed for a form without it,
/// so [`settle`] alone would not see a rule only the issued text matched. A
/// check that ran out of time saw too little to answer. One that could not
/// read `issued` names no rule, and `full` read whole has every rule for it.
pub(super) fn no_rule_lost(issued: &PreToolResultV1, full: &PreToolResultV1) -> bool {
    let (Some(rules), Some(others)) = (&issued.command_extensions, &full.command_extensions) else {
        return false;
    };
    let ran_out = |batch: &NativeCommandObservationsV1| {
        let kind = batch.evaluation_error_kind.as_deref();
        kind.is_some_and(|kind| kind.starts_with("deadline_expired"))
    };
    !ran_out(rules)
        && !ran_out(others)
        && (others.evaluation_error.is_none()
            && rules.evaluation_error_kind.as_deref() == Some("unmodeled_construct")
            || rules.evaluation_error_kind == others.evaluation_error_kind)
        && every_match_kept(issued, full)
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

#[cfg(test)]
#[path = "generic_nested_spelling_tests.rs"]
mod tests;
