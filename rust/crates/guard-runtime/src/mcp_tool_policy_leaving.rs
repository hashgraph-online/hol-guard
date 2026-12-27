//! A relayed call that would send private text away is held (B1 to B7).
//!
//! `browser_leak_relay.rs` finds the reason before the first pass. A block stays a block. An
//! approval saved for this exact call still settles it, and a saved site does not.

use guard_command::effect_decision::GuardAction;
use guard_contracts::McpToolPolicySubjectV1;

use super::{most_restrictive, Ctx};
use crate::browser_leak::REASON_CODE;
use crate::mcp_tool_policy_decision::{replaced, Current};

pub(super) fn ask(ctx: &Ctx, subject: &McpToolPolicySubjectV1, current: Current) -> Current {
    let reason = ctx.memo.and_then(|memo| memo.leaving_for(subject));
    let Some(reason) = reason.filter(|_| current.action != GuardAction::Block) else {
        return current;
    };
    let action = most_restrictive(current.action, GuardAction::Review);
    replaced(current, action, REASON_CODE, reason)
}
