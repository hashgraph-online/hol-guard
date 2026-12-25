//! The steps of a batched browser call, each held to the saved site blocks and the team policy as a
//! call of its own (SBP-T010). A batch is refused when one of its steps would be.

use guard_command::browser_batch::{browser_batch_parts, part_artifact};
use guard_command::effect_decision::GuardAction;
use guard_contracts::{McpToolArgumentsV1, McpToolPolicySubjectV1};
use serde_json::Value;

use super::{blocked_by_site, site_denied};
use crate::browser_grant_scope::arguments_map;
use crate::mcp_tool_policy_decision::Current;
use crate::mcp_tool_policy_flow::{team_steer, Ctx, Flow, Phase};
use crate::mcp_tool_policy_grants::browser_intent;

/// Each step `subject` batches, as the subject it would be alone. A call that is no batch, or one
/// whose steps cannot be read, has none and keeps the review of the whole call.
fn steps(subject: &McpToolPolicySubjectV1) -> Vec<McpToolPolicySubjectV1> {
    let artifact = &subject.artifact;
    let server = artifact.metadata.get("server_name").and_then(Value::as_str);
    let parts = server
        .zip(artifact.command.as_deref())
        .and_then(|(server, tool)| {
            let arguments = Value::Object(arguments_map(&subject.arguments));
            browser_batch_parts(server, tool, &arguments)
        });
    parts
        .into_iter()
        .flatten()
        .map(|part| McpToolPolicySubjectV1 {
            artifact: part_artifact(artifact, &part.tool),
            arguments: McpToolArgumentsV1::Mapping {
                entries: part.arguments.into_iter().collect(),
            },
            ..subject.clone()
        })
        .collect()
}

/// The block a saved site block or the team policy gives any one step.
pub(crate) fn refused(
    ctx: &Ctx,
    phase: Phase,
    subject: &McpToolPolicySubjectV1,
    current: &Current,
) -> Flow<Option<Current>> {
    for step in steps(subject) {
        let intent = browser_intent(&step)?;
        if current.action != GuardAction::Block
            && site_denied(ctx, phase, &step.harness, intent.as_ref())?
        {
            return Ok(Some(blocked_by_site(current.clone())));
        }
        if let Some(refused) = team_steer::refused(ctx, &step, intent.as_ref(), current) {
            return Ok(Some(refused));
        }
    }
    Ok(None)
}

/// Raises the batch to an approval of its own when the policy always asks about one of its steps.
pub(crate) fn always_ask(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    current: Current,
) -> Flow<Current> {
    steps(subject).iter().try_fold(current, |current, step| {
        let intent = browser_intent(step)?;
        Ok(team_steer::always_ask(ctx, step, intent.as_ref(), current))
    })
}

#[cfg(test)]
#[path = "mcp_tool_policy_batch_tests.rs"]
mod tests;
