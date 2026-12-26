//! The site deny step of a browser call's evaluation (BP-T064, PRD 5.5).
//!
//! It runs after the first-party R-SELF block and before every grant and
//! contributed default: a browser call whose origin, or whose origin's site
//! group, the user blocked is a block, whatever a grant or catalog item would
//! allow. Only a block the approval gate filed under a deny selector counts.

use guard_command::effect_decision::GuardAction;
use guard_contracts::BrowserAutomationIntentV1;
use serde_json::{json, Value};

use crate::browser_site_deny::{call_deny_selectors, SITE_DENY_SOURCE, SITE_DENY_SUMMARY};
use crate::mcp_tool_policy_decision::{replaced, Current};
use crate::mcp_tool_policy_flow::{Ctx, Flow, Phase, Stop, ERR_OBSERVATION};

/// The call as the block a saved site deny makes it, with a reason the agent reads.
pub(crate) fn blocked_by_site(current: Current) -> Current {
    replaced(
        current,
        GuardAction::Block,
        SITE_DENY_SOURCE,
        SITE_DENY_SUMMARY,
    )
}

/// Whether a saved site deny covers this call.
pub(crate) fn site_denied(
    ctx: &Ctx,
    phase: Phase,
    harness: &str,
    intent: Option<&BrowserAutomationIntentV1>,
) -> Flow<bool> {
    let Some(intent) = intent else {
        return Ok(false);
    };
    let selectors = call_deny_selectors(
        intent.target_origin.as_deref(),
        intent.target_url.as_deref(),
    );
    for selector in selectors {
        let lookup = ctx.ask(json!({
            "kind": "grant_lookup",
            "phase": phase.as_str(),
            "harness": harness,
            "selector": selector,
        }))?;
        let row = match lookup.get("decision") {
            Some(Value::Null) => continue,
            Some(Value::Object(row)) => row,
            _ => return Err(Stop::Fail(ERR_OBSERVATION)),
        };
        // A row without a string action and source is a malformed answer,
        // never a miss.
        let text = |key: &str| row.get(key).and_then(Value::as_str);
        let (Some(action), Some(source)) = (text("action"), text("source")) else {
            return Err(Stop::Fail(ERR_OBSERVATION));
        };
        if action == "block" && source == "approval-gate" {
            return Ok(true);
        }
    }
    Ok(false)
}

#[path = "mcp_tool_policy_batch.rs"]
pub(crate) mod batch;
