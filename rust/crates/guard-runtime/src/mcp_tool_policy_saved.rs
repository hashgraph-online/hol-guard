//! The saved evidence an MCP tool-call policy pass reads for a call: the stored
//! row its exact key names, or why a stored row was not reused.

use guard_contracts::{BrowserAutomationIntentV1, McpToolPolicySubjectV1};
use serde_json::{json, Map, Value};

use super::{field, invalid, return_need, row_of, Ctx, Flow, Phase};
use crate::mcp_tool_policy_grants::{exact_match_context, lookup_context};
use crate::mcp_tool_policy_lookup::policy_lookup;

/// The validation reason of a stored row the store refused on integrity.
const INTEGRITY_FAILURE: &str = "approval_reuse_integrity_failure";

/// Whether the saved evidence holds no row for the call: no lookup answer, or a plain miss. A row
/// the store refused on integrity is not a miss.
pub(super) fn holds_no_row(saved: Option<&Saved>) -> bool {
    saved.is_none_or(|saved| {
        saved.row.is_none() && saved.validation_reason.as_deref() != Some(INTEGRITY_FAILURE)
    })
}

/// What the saved evidence for this call says, before composition.
pub(super) struct Saved {
    pub(super) row: Option<Map<String, Value>>,
    pub(super) action: Value,
    pub(super) validation_reason: Option<String>,
}

/// A URL-less call is looked up on the relayed page's site first. An allow saved while no page was
/// known names no site, so a miss there falls back to that plain key: the approval it holds. A
/// site row the store refused on integrity is not a miss: its forced reapproval stands.
pub(super) fn saved_evidence(
    ctx: &Ctx,
    phase: Phase,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
) -> Flow<Option<Saved>> {
    let paged = lookup_context(intent, &subject.arguments, ctx.page_url);
    let plain = exact_match_context(intent).filter(|plain| Some(plain) != paged.as_ref());
    let found = saved_under(ctx, phase, subject, paged)?;
    let missed = found.as_ref().is_none_or(|saved| {
        saved.row.is_none() && saved.validation_reason.as_deref() != Some(INTEGRITY_FAILURE)
    });
    match plain {
        Some(plain) if missed => saved_under(ctx, phase, subject, Some(plain)),
        _ => Ok(found),
    }
}

fn saved_under(
    ctx: &Ctx,
    phase: Phase,
    subject: &McpToolPolicySubjectV1,
    context: Option<String>,
) -> Flow<Option<Saved>> {
    let need = json!({
        "kind": "policy_lookup",
        "phase": phase.as_str(),
        "harness": subject.harness,
        "artifact_id": subject.artifact_id,
        "artifact_hash": subject.artifact_hash,
        "workspace": subject.workspace,
        "publisher": subject.publisher,
        "runtime_exact_match_context": context.as_deref(),
        "memory_command": subject.artifact.command,
        "memory_artifact_type": subject.artifact_type,
        "memory_artifact_name": subject.artifact.name,
    });
    let read;
    let lookup = match (ctx.lookup, phase) {
        // Only the initial pass reads the store: a fresh pass judges a refreshed subject the
        // caller's evidence was not built for. Every round replays this pass, so a pinned
        // observation wins over a new read, and a saved row (which a claim can consume) is
        // pinned as an observation instead of being trusted to be read the same way again.
        (Some(input), Phase::Initial) if !ctx.has_observed(&need) => {
            read = policy_lookup(input, subject, context)?;
            if field(&read, "decision")?.is_null() {
                &read
            } else {
                return_need(&need)?
            }
        }
        _ => ctx.ask(need)?,
    };
    let row = row_of(field(lookup, "decision")?)?;
    let Some(ignored) = field(lookup, "ignored_local_integrity")?.as_bool() else {
        return invalid();
    };
    if row.is_none() && !ignored {
        // The caller diagnoses a miss in the same effect when it can, saving a
        // round trip; the stand-alone effect remains for callers that do not.
        let diagnosed = match lookup.get("reuse_diagnostic") {
            Some(inline) => inline,
            None => ctx.ask(json!({
                "kind": "reuse_diagnostic",
                "phase": phase.as_str(),
                "harness": subject.harness,
                "artifact_id": subject.artifact_id,
                "artifact_hash": subject.artifact_hash,
                "workspace": subject.workspace,
                "publisher": subject.publisher,
            }))?,
        };
        return Ok(match field(diagnosed, "reason")? {
            Value::Null => None,
            Value::String(reason) => Some(Saved {
                row: None,
                action: Value::String("allow".to_owned()),
                validation_reason: Some(reason.clone()),
            }),
            _ => return invalid(),
        });
    }
    let action = match &row {
        Some(row) => row.get("action").cloned().unwrap_or(Value::Null),
        None => Value::String("require-reapproval".to_owned()),
    };
    let allow = row
        .as_ref()
        .is_some_and(|row| row.get("action") == Some(&json!("allow")));
    let validation_reason = if ignored {
        Some(INTEGRITY_FAILURE.to_owned())
    } else if let (true, Some(row)) = (allow, &row) {
        let saved_token = row.get("artifact_hash").unwrap_or(&Value::Null);
        crate::context_digest::validate_context_tokens(
            saved_token,
            &Value::String(subject.artifact_hash.clone()),
        )
    } else {
        None
    };
    Ok(Some(Saved {
        row,
        action,
        validation_reason,
    }))
}

#[cfg(test)]
#[path = "mcp_tool_policy_saved_tests.rs"]
mod tests;
