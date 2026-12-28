//! A list that opens with `NAME=value`, on Windows.
//!
//! `D=src; python3 $D/a.py` runs in the workspace sandbox as the steps the
//! planner reads once the value is written out. The hook judges that list, by
//! the same rules as if it had been typed so, and the sandbox reads the raw text
//! the same way. Only a run in the sandbox is taken from here: any other answer
//! leaves the command the decision it has.
use crate::contained_entry::{self, UNFINISHED_ENTRY_REASON};
use crate::pretool::windows_workspace::written_out;
use crate::pretool::workspace_contained::{entry, mark_contained, REASON};
use crate::pretool::{PathContext, ENTRY_REASON_TEXT};
use guard_contracts::PreToolResultV1;
use serde_json::Value;
use std::path::Path;

pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    (harness, event): (&str, &str),
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if !cfg!(windows)
        || raw.minimum_action != "review"
        || raw.reason_code != "native_command_review_required"
        || raw.action.sensitive_target
        || !contained_entry::enabled(context.guard_home.map(Path::new), harness)
        || !entry::serves(context.guard_home, harness, event, payload)
    {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let Some(list) = written_out(&command) else {
        return raw;
    };
    // The sandbox reads the raw text, so it has to read as the judged list.
    let steps = entry::windows::launch_chain(context, &command);
    if steps.is_none() || steps != entry::windows::launch_chain(context, &list) {
        return raw;
    }
    let judge = |text: &str| judge(&super::payload_with_command(payload, &command, text));
    let mut judged = judge(&list);
    // One program left alone is answered for the read-only sandbox. The run
    // here is the project one, so it is judged as a step of a list there.
    if judged.minimum_action == "sandbox-required" && judged.reason_code != REASON {
        judged = judge(&format!("echo ok; {list}"));
    }
    let clean = judged
        .command_extensions
        .as_ref()
        .is_none_or(|read| read.evaluation_error.is_none());
    if judged.minimum_action != "sandbox-required"
        || judged.reason_code != REASON
        || judged.action.sensitive_target
        || !clean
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
