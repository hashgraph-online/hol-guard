//! Git steps inside a Windows workspace command list, such as
//! `cd ../other && git status --short && node node_modules/jest/bin/jest.js`.
//!
//! The sandbox cannot run Git on the user's repository, so the sink runs each
//! Git step outside it, and only after Guard proves that step again on its own
//! with the directory it runs in. The list is admitted only when the
//! sandboxed part passes as a contained run and every Git step passes
//! as an allowed command, so the list admits nothing its parts would not
//! admit separately.
use super::contained_publish::{allowed, clean_evidence};
use crate::pretool::windows_workspace::{
    read_only_script, split_with_hosts, without_hosts, Action,
};
use crate::pretool::workspace_contained::{mark_contained, REASON};
use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;
use serde_json::Value;

/// What the sandboxed part may be judged as on its own: the workspace sandbox,
/// or the read-only route a lone test run takes (`node node_modules/jest/bin/jest.js`
/// judges as the Vitest/Jest route, `.venv/bin/pytest -q` as the pytest one).
/// Either way the part is a run Guard already contains, and the list itself
/// still runs as the steps the planner read, in the workspace sandbox.
const SANDBOXED: [&str; 5] = [
    REASON,
    "native_node_test_readonly_containment_required",
    "native_package_test_readonly_containment_required",
    "native_pytest_readonly_containment_required",
    "native_vitest_readonly_containment_required",
];

/// What a lone Python script that only reads is judged as. It counts only for a
/// list whose planner starts that script in the read-only sandbox as well.
const READ_ONLY_SCRIPT: &str = "native_python_eval_readonly_containment_required";

/// The Git execution-context floor: a Git read whose configuration Guard
/// could not prove unchanged by the steps before it, or could not prove at
/// all. Here every Git step is judged again on its own below, with the
/// directory it runs in, and the sink judges it once more right before it
/// runs, after the earlier steps have finished. The sandboxed steps run on a
/// copy that withholds `.git` and never copy a change back into it. So the
/// order the floor asks about is settled by those two proofs, and a helper
/// either proof finds keeps the list in review.
fn git_order_floor(raw: &PreToolResultV1) -> bool {
    raw.reason_code == "native_git_execution_context_review"
        && raw.minimum_action == "require-reapproval"
}

/// The list as a sandboxed run with proven Git steps beside it, or `raw`
/// unchanged when any part would not pass on its own.
pub(crate) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if !cfg!(windows)
        || !(raw.minimum_action == "review" || git_order_floor(&raw))
        || raw.action.sensitive_target
        || !clean_evidence(&raw)
    {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    // The planner checks the workspace itself, and the sandboxed part is
    // judged again below, so the directory is taken as reported.
    let Some(workspace) = context.cwd.map(std::path::PathBuf::from) else {
        return raw;
    };
    let Some(chain) = split_with_hosts(&command, &workspace, context.home_dir) else {
        return raw;
    };
    let hosts: Vec<&str> = chain
        .steps
        .iter()
        .filter_map(|step| match &step.action {
            Action::Host(host) => Some(host.text.as_str()),
            _ => None,
        })
        .collect();
    if hosts.is_empty() {
        return raw;
    }
    let judged = |text: &str| {
        let projected = super::payload_with_command(payload, &command, text);
        (projected != *payload).then(|| evaluate(&projected))
    };
    // A list of Git steps alone has no sandboxed part to judge; each step is
    // judged below, and again by the sink right before it runs.
    let only_hosts = chain
        .steps
        .iter()
        .all(|step| matches!(step.action, Action::Host(_) | Action::Enter { .. }));
    let contained = if only_hosts {
        true
    } else {
        let Some(sandboxed) = without_hosts(&command) else {
            return raw;
        };
        judged(&sandboxed).is_some_and(|first| {
            first.minimum_action == "sandbox-required"
                && (SANDBOXED.contains(&first.reason_code.as_str())
                    || first.reason_code == READ_ONLY_SCRIPT && read_only_script(&chain).is_some())
        })
    };
    if !contained
        || !hosts
            .iter()
            .all(|text| judged(text).is_some_and(|second| allowed(&second)))
    {
        return raw;
    }
    let mut result = raw;
    mark_contained(&mut result);
    result
}
