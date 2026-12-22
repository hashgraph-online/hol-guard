//! BPN-T074: how typing a saved secret steers a relayed call's policy (`browser_fill.rs`).
//!
//! The first use of a secret asks even where a grant, a read list or an extension choice already
//! allows typing. Its approval settles that review as it settles any other. After it, a call that
//! types nothing else needs no card on the bound site. A site the user blocked, an extension
//! choice and a provider floor still decide first.

use guard_command::effect_decision::GuardAction;
use guard_contracts::McpToolPolicySubjectV1;

use super::{replaced, Ctx};
use crate::browser_fill::Fill;
use crate::mcp_tool_policy_decision::Current;

const FIRST_USE: &str = "This saved secret has not been typed on this site before.";
const BOUND: &str = "This saved secret was approved for this site.";

fn fill<'a>(ctx: &'a Ctx, subject: &McpToolPolicySubjectV1) -> Option<&'a Fill> {
    ctx.memo.and_then(|memo| memo.fill_for(subject))
}

/// Raises an allow to a review while a named secret waits for its first approval.
pub(super) fn ask_first(ctx: &Ctx, subject: &McpToolPolicySubjectV1, current: Current) -> Current {
    let first = fill(ctx, subject).is_some_and(Fill::asks_first);
    if !first || !matches!(current.action, GuardAction::Allow | GuardAction::Warn) {
        return current;
    }
    replaced(current, GuardAction::Review, "heuristic", FIRST_USE)
}

/// Lifts the review of a call that only types approved secrets on their own site.
pub(super) fn keep_quiet(ctx: &Ctx, subject: &McpToolPolicySubjectV1, current: Current) -> Current {
    let quiet = fill(ctx, subject).is_some_and(Fill::is_quiet);
    if !quiet || current.action != GuardAction::Review {
        return current;
    }
    replaced(current, GuardAction::Allow, "temporary-mcp-grant", BOUND)
}

#[cfg(test)]
#[path = "mcp_tool_policy_fill_tests.rs"]
mod tests;
