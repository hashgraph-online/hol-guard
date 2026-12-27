//! A list that saves a program's output to a project file, on Windows.
//!
//! `mkdir -p out && python3 calc.py > out/run.log` runs in the workspace
//! sandbox as the steps the planner reads, and the sandbox writes the file in
//! its private copy. The list is judged without the save, with the file it
//! writes in view, and has to earn that sandbox on its own. A lone program is
//! read the same way. One that only reads would run without write access; its
//! save needs the sandbox that writes, as saving to a new file already does.

use super::redirect_projection::project_saved_list;
use crate::contained_entry;
use crate::harness_config_names::saved_file_steers_harness;
use crate::pretool::restricted_test_commands::test_script_name;
use crate::pretool::script_content::{read_only::read_only, Language};
use crate::pretool::windows_workspace::{Action, Chain, FileStep, Program};
use crate::pretool::workspace_contained::host_triggers::is_host_trigger;
use crate::pretool::workspace_contained::{entry, mark_contained, REASON};
use crate::pretool::PathContext;
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// What a list is held for when nothing but its save is wrong with it.
const HELD_FOR_ITS_FILE: [&str; 2] = [
    "native_command_review_required",
    "native_command_redirect_write_review",
];

/// The answer for a lone script that only reads.
const READ_ONLY_SCRIPT: &str = "native_python_eval_readonly_containment_required";

/// The list as a sandboxed run that saves its own output, or `raw` unchanged.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    (context, execution_environment): (PathContext<'_>, Option<&GuardExecutionEnvironmentV1>),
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
    let Some(chain) = entry::windows::launch_chain(context, &command) else {
        return raw;
    };
    let saves = saves_last(&chain, |file| {
        let operand = file.to_string_lossy().replace('\\', "/");
        entry::may_be_written_over(&chain.root, &operand, context, execution_environment)
    });
    if !saves {
        return raw;
    }
    let Some(plain) = project_saved_list(&command, context).filter(|plain| plain.writes_file)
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
        || !(judged.reason_code == REASON
            || judged.reason_code == READ_ONLY_SCRIPT && plain_script(&chain))
        || judged.action.sensitive_target
        || !same_evidence(&raw, &judged)
    {
        return raw;
    }
    let mut result = raw;
    mark_contained(&mut result);
    result
}

/// Whether the list is one ordinary script file whose source only reads. The
/// same answer is given to programs that are merely kept from writing (inline
/// Python, a test run), and the sandbox that saves the output would let them.
///
/// The scan of the source can miss a write, such as `open` with a computed
/// mode. That gains an ordinary script nothing, since one that plainly writes
/// is given this sandbox too. A test-named one that writes is not, so none is
/// taken on the scan's word.
fn plain_script(chain: &Chain) -> bool {
    let [step] = chain.steps.as_slice() else {
        return false;
    };
    let Action::Run(run) = &step.action else {
        return false;
    };
    let Program::PythonScript { script, .. } = &run.program else {
        return false;
    };
    !test_script_name(script)
        && read_only(Language::Python, &chain.root.join(&run.cwd).join(script))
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

/// Whether one program's output is saved and any later step only reads and
/// prints: a program started later could load the file, and what it holds was
/// never judged. A file that tools outside the sandbox act on, or
/// that an agent reads as instructions, is not saved to. One that is there
/// already is saved to only if `may_be_written_over` finds nothing to lose, as
/// for the log of an earlier run that Git ignores. A list that removes that
/// file itself is judged for the removal. A note written by the shell reads as
/// a print once its redirect is gone, and a moved file may stand where the
/// save goes, so neither is in such a list.
fn saves_last(chain: &Chain, may_be_written_over: impl Fn(&Path) -> bool) -> bool {
    let mut saved = false;
    let mut removed: Vec<&Path> = Vec::new();
    chain.steps.iter().all(|step| match &step.action {
        Action::Run(run) => {
            let reads = matches!(run.program, Program::Reader { .. });
            if saved && (!reads || run.redirect.is_some()) {
                return false;
            }
            let Some(file) = &run.redirect else {
                return true;
            };
            saved = true;
            let free = std::fs::symlink_metadata(file)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                || removed.iter().any(|path| file.starts_with(path));
            let inside = file.strip_prefix(&chain.root);
            inside.is_ok_and(|file| {
                !saved_file_steers_harness(file) && (free || may_be_written_over(file))
            }) && !is_host_trigger(&file.to_string_lossy().replace('\\', "/"))
        }
        Action::Remove { paths, .. } => {
            removed.extend(paths.iter().map(PathBuf::as_path));
            !saved
        }
        Action::Files(FileStep::Write { .. } | FileStep::Move { .. }) => false,
        Action::Files(_) | Action::Host(_) => !saved,
        Action::Enter { .. }
        | Action::Print { .. }
        | Action::PrintStatus { .. }
        | Action::Fail { .. }
        | Action::SaveStatus
        | Action::ExitSaved
        | Action::List { .. } => true,
    }) && saved
}
