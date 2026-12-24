//! A command that enters another project by its full path first and writes
//! files there: `cd ~/work/service && make check > build.log 2>&1`.
//!
//! With contained entry on, the launch roots the box in the project the `cd`
//! enters. The reading from the session's own folder sees a write that leaves
//! that folder and keeps the review. Here the text after the `cd` is judged
//! from the project, as in a session started there, and has to earn the
//! sandbox by itself. The whole command has to earn it from the session's
//! folder too, with the files it writes in view, so entering a project never
//! admits what either reading holds.

use std::path::Path;
use std::time::Instant;

use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::Value;

use super::super::command_rewrite::payload_with_command;
use super::super::evaluate_envelope;
use crate::native_command_controls::CompiledNativeCommandControls;
use crate::pretool::workspace_contained::{self, entry};
use crate::pretool::PathContext;

/// The sandbox verdict for `command` when it writes in a project it enters.
/// `None` keeps the decision it has.
#[allow(clippy::too_many_arguments)]
pub(super) fn contained(
    harness: &str,
    event: &str,
    payload: &Value,
    command: &str,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> Option<PreToolResultV1> {
    if !entry::serves(context.guard_home, harness, event, payload) {
        return None;
    }
    let home = context.home_dir.map(Path::new)?;
    let session = workspace_contained::sandbox_directory(context)?;
    let root = crate::contained_box_fit::launch_root(command, &session, home)?;
    let rest = entry::launch_folder::without_entering(command, &root, Some(home))?;
    let (projected, _, named, _) = super::project_scan(command, Some(&root))?;
    if named.written.is_empty() || entry::raw_shape(command, &root, Some(home)).is_none() {
        return None;
    }
    let sandboxed = |result: &PreToolResultV1| {
        result.reason_code == workspace_contained::REASON
            && result.minimum_action == "sandbox-required"
            && !result.action.sensitive_target
    };
    let inside = PathContext {
        cwd: Some(root.to_str()?),
        ..context
    };
    let there = super::contained_here(
        harness,
        event,
        &payload_with_command(payload, command, rest),
        rest,
        controls,
        deadline,
        inside,
        execution_environment,
    )?;
    if !sandboxed(&there) {
        return None;
    }
    let _written = entry::judge_as_written(command, &named.written);
    let whole = evaluate_envelope(
        harness,
        event,
        &payload_with_command(payload, command, &projected),
        controls,
        deadline,
        context,
        execution_environment,
        false,
    );
    sandboxed(&whole).then_some(whole)
}

#[cfg(test)]
#[path = "workspace_redirects_project_tests.rs"]
mod tests;
