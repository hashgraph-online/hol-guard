//! SBP D5: the first ordinary step on a new site, in a browser and a session with nothing private.
//!
//! The relay started a throw-away browser, knows the page and names the control as an ordinary one
//! (`mcp_relay_resident_first_click.rs`). The session read nothing of the person's
//! (`browser_leak_clean.rs`). Only then a plain click or typed search needs no card. A step that
//! sends, pays, deletes or signs in has its own risk and still asks. So does whatever the person, a
//! team, an extension or the leak check stops.

use guard_command::effect_decision::GuardAction;
use guard_contracts::{BrowserAutomationIntentV1, McpToolPolicySubjectV1};
use serde_json::Value;

use super::{replaced, Ctx};
use crate::browser_delegated_task::intent_category;
use crate::browser_grant_eligibility::{grant_tier, surface_clean, GrantTier};
use crate::mcp_tool_policy_decision::Current;
use crate::mcp_tool_policy_grants::risks_allow_grant;

const ORDINARY: &str = "browser_interaction";
pub(crate) const CLEAN: &str =
    "An ordinary step in a throw-away browser, in a session that has read nothing private.";

pub(super) fn keep_quiet(
    ctx: &Ctx,
    subject: &McpToolPolicySubjectV1,
    intent: Option<&BrowserAutomationIntentV1>,
    current: Current,
) -> Current {
    let clean = ctx.memo.is_some_and(|memo| memo.clean_for(subject));
    if !clean || current.action != GuardAction::Review {
        return current;
    }
    let Some(Value::Object(intent)) = intent.and_then(|it| serde_json::to_value(it).ok()) else {
        return current;
    };
    let ordinary = intent_category(&intent) == Some(ORDINARY)
        && matches!(
            grant_tier(ORDINARY, &current.risk_categories),
            Some(GrantTier::Routine)
        )
        && surface_clean(&intent)
        && risks_allow_grant(ORDINARY, &current.risk_categories);
    if !ordinary {
        return current;
    }
    replaced(current, GuardAction::Allow, "temporary-mcp-grant", CLEAN)
}

#[cfg(test)]
#[path = "mcp_tool_policy_clean_tests.rs"]
mod tests;
