//! Git steps inside a Windows workspace command list, such as
//! `cd ../other && git status --short && node node_modules/jest/bin/jest.js`.
//!
//! The sandbox cannot run Git on the user's repository, so the sink runs each
//! Git step outside it, and only after Guard proves that step again on its own
//! with the directory it runs in. The list is admitted only when the
//! sandboxed part passes as the workspace sandbox and every Git step passes
//! as an allowed command, so the list admits nothing its parts would not
//! admit separately.
use super::contained_publish::{allowed, clean_evidence};
use crate::pretool::windows_workspace::{split_with_hosts, without_hosts, Action, Program};
use crate::pretool::workspace_contained::{mark_contained, REASON};
use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;
use serde_json::Value;

/// The list as a sandboxed run with proven Git steps beside it, or `raw`
/// unchanged when any part would not pass on its own.
pub(crate) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: PathContext<'_>,
    evaluate: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if !cfg!(windows)
        || raw.minimum_action != "review"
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
    // The snapshot runner stages `node.exe` only, so a Bun run keeps its review.
    let bun = chain.steps.iter().any(|step| {
        matches!(&step.action, Action::Run(run) if matches!(run.program, Program::Bun { .. }))
    });
    if hosts.is_empty() || bun {
        return raw;
    }
    let Some(sandboxed) = without_hosts(&command) else {
        return raw;
    };
    let judged = |text: &str| {
        let projected = super::payload_with_command(payload, &command, text);
        (projected != *payload).then(|| evaluate(&projected))
    };
    let contained = judged(&sandboxed).is_some_and(|first| {
        first.minimum_action == "sandbox-required" && first.reason_code == REASON
    });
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
