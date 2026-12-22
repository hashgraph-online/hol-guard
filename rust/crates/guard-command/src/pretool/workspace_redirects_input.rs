//! Input redirects ahead of the workspace sandbox.
//!
//! The workspace route judges the text with every redirect removed, so
//! `wc -l < out.log` became a bare `wc -l` that reads standard input with
//! no file named, which only the sandbox bounds, and the read went to the
//! sandbox while `cat out.log | wc -l` was allowed outright. The input
//! projection spells the redirect as that pipe. When the spelled text earns
//! a plain allow and touches nothing sensitive, the redirect projection
//! decides the command itself and the sandbox is not needed. Anything else,
//! such as `python3 < x.py`, keeps the workspace route it had.

use super::super::redirect_projection::RedirectProjection;
use guard_contracts::GuardExecutionEnvironmentV1;
use serde_json::Value;
use std::time::Instant;

use crate::native_command_controls::CompiledNativeCommandControls;

#[allow(clippy::too_many_arguments)]
pub(super) fn spelled_read_allowed(
    harness: &str,
    event: &str,
    payload: &Value,
    command: &str,
    projection: &RedirectProjection,
    controls: Option<&CompiledNativeCommandControls>,
    deadline: Option<Instant>,
    context: crate::pretool::PathContext<'_>,
    execution_environment: Option<&GuardExecutionEnvironmentV1>,
) -> bool {
    if !projection.reads_input {
        return false;
    }
    let spelled_payload =
        super::super::command_rewrite::payload_with_command(payload, command, &projection.command);
    let spelled = super::super::evaluate_envelope(
        harness,
        event,
        &spelled_payload,
        controls,
        deadline,
        context,
        execution_environment,
        false,
    );
    spelled.minimum_action == "allow"
        && spelled.decision == "allow"
        && !spelled.action.sensitive_target
}
