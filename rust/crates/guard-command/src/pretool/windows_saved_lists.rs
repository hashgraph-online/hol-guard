//! A list that saves a program's output to a project file, on Windows.
//!
//! `mkdir -p out && python3 calc.py > out/run.log` runs in the workspace
//! sandbox as the steps the planner reads, and the sandbox writes the file in
//! its private copy. The list is judged without the save, with the file it
//! writes in view, and has to earn that sandbox on its own. A lone
//! program is not read here: it keeps the decision it has.
//!
//! Such a list runs whole on that copy or not at all. The other Windows route
//! runs each program on the live project and asks nothing about the file again.

use super::redirect_projection::{project_list, saved_list_raw_keeps_review};
use crate::contained_entry::{self, UNFINISHED_ENTRY_REASON};
use crate::harness_config_names::saved_file_steers_harness;
use crate::pretool::windows_workspace::{Action, Chain, FileStep, Program};
use crate::pretool::workspace_contained::host_triggers::is_host_trigger;
use crate::pretool::workspace_contained::{entry, mark_contained, REASON};
use crate::pretool::{PathContext, ENTRY_REASON_TEXT};
use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::path::Path;

/// What a list is held for when nothing but its save is wrong with it.
const HELD_FOR_ITS_FILE: [&str; 2] = [
    "native_command_review_required",
    "native_command_redirect_write_review",
];

/// The list as a sandboxed run that saves its own output, or `raw` unchanged.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    (harness, event): (&str, &str),
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if !cfg!(windows)
        || raw.minimum_action != "review"
        || !HELD_FOR_ITS_FILE.contains(&raw.reason_code.as_str())
        || raw.action.sensitive_target
        || !contained_entry::enabled(context.guard_home.map(Path::new), harness)
        || !entry::serves(context.guard_home, harness, event, payload)
    {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
        .filter(|command| command.contains('>'))
    else {
        return raw;
    };
    if !entry::windows::launch_chain(context, &command).is_some_and(|chain| saves_last(&chain)) {
        return raw;
    }
    if saved_list_raw_keeps_review(&command) {
        return raw;
    }
    let Some(plain) = project_list(&command, context, true).filter(|plain| plain.writes_file)
    else {
        return raw;
    };
    let projected = super::payload_with_command(payload, &command, &plain.command);
    if projected == *payload {
        return raw;
    }
    let judged = {
        // The screens are shown the file the save would write over.
        let _written = entry::judge_as_written(&command, &plain.written);
        evaluate(&projected)
    };
    if judged.minimum_action != "sandbox-required"
        || judged.reason_code != REASON
        || judged.action.sensitive_target
        || !same_evidence(&raw, &judged)
    {
        return raw;
    }
    let mut result = raw;
    mark_contained(&mut result);
    // The words name the route: see `contained_expectation::workspace_chain`.
    result.reason = if judged.reason == UNFINISHED_ENTRY_REASON {
        judged.reason
    } else {
        ENTRY_REASON_TEXT.into()
    };
    result
}

/// Whether the extensions read the list the same way with its save. The
/// sandbox was earned under what they saw without it.
fn same_evidence(raw: &PreToolResultV1, judged: &PreToolResultV1) -> bool {
    raw.command_extensions
        .as_ref()
        .zip(judged.command_extensions.as_ref())
        .is_some_and(|(raw, judged)| {
            raw.evaluation_error.is_none()
                && judged.evaluation_error.is_none()
                && raw.observations == judged.observations
                && raw.permission_observations == judged.permission_observations
        })
}

/// Whether one program's output is saved and the list only reads and prints
/// from there on: a program started later could load the file, and what it
/// holds was never judged. A file that tools outside the sandbox act on, or
/// that an agent reads as instructions, is not saved to. What the save would
/// write over is asked when the list enters the sandbox
/// ([`entry::saves_over_work`]), and again there before anything starts. A note
/// written by the shell reads as a print once its redirect is gone, and a
/// moved file may stand where the save goes, so neither is in such a list. The
/// screens read the file's name from the folder the list starts in, so no `cd`
/// comes before the save.
pub(super) fn saves_last(chain: &Chain) -> bool {
    let (mut saved, mut moved) = (false, false);
    chain.steps.len() > 1
        && chain.steps.iter().all(|step| match &step.action {
            Action::Run(run) => {
                let reads = matches!(run.program, Program::Reader { .. });
                if saved && (!reads || run.redirect.is_some()) {
                    return false;
                }
                let Some(file) = &run.redirect else {
                    return true;
                };
                if moved {
                    return false;
                }
                saved = true;
                let inside = file.strip_prefix(&chain.root);
                inside.is_ok_and(|file| !saved_file_steers_harness(file))
                    && !is_host_trigger(&file.to_string_lossy().replace('\\', "/"))
            }
            Action::Files(FileStep::Write { .. } | FileStep::Move { .. }) => false,
            Action::Remove { .. } | Action::Files(_) | Action::Host(_) => !saved,
            Action::Enter { .. } => {
                moved = true;
                true
            }
            Action::Print { .. }
            | Action::PrintStatus { .. }
            | Action::Fail { .. }
            | Action::SaveStatus
            | Action::ExitSaved
            | Action::List { .. } => true,
        })
        && saved
}
