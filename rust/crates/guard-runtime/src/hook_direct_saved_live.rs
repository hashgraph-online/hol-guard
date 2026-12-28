//! The ask cap for a browser review the hook lane is about to file (BPN-T069).

use super::review_queue::ASK_MODE;
use super::review_request::browser::HookLaunch;
use super::{blocked_verdict, render, Context, HookDirectDefer};
use crate::browser_live::{
    call::{AskPlace, Call},
    hook,
};
use guard_command::hook_responses::Object;
use serde_json::Value;
use std::path::Path;

/// The browser call this hook asks about, for the ask ledger and the strip.
pub(super) fn call(context: &Context<'_>) -> Option<Call> {
    let launch = HookLaunch {
        workspace: Some(context.workspace),
        home_dir: Some(context.home_dir),
    };
    hook::call(
        Path::new(context.guard_home),
        context.harness,
        context.payload,
        launch,
    )
}

/// Whether the review is filed without asking anyone, as `safe-alternative` and a quiet hold do. Such a review
/// is not an ask, so it takes no place and does not count.
fn silent(context: &Context<'_>, result: &Object) -> bool {
    let mode = context.binding.review.blocked_request_mode.as_deref();
    mode.is_some_and(|mode| mode != ASK_MODE) || crate::browser_leak::is_quiet_hold(result)
}

/// The place this ask takes in its session, kept once its card is filed, or the block that replaces
/// the card of an ask past the cap, once the session is paused.
pub(super) fn over_cap(
    context: &Context<'_>,
    result: &Object,
    call: Option<&Call>,
) -> Result<Result<Option<AskPlace>, Value>, HookDirectDefer> {
    let Some(call) = call.filter(|_| !silent(context, result)) else {
        return Ok(Ok(None));
    };
    let cap = crate::guard_config_load::browser_ask_cap(Path::new(context.guard_home));
    let (reason_code, reason) = match call.over_cap(cap) {
        Ok(place) => return Ok(Ok(Some(place))),
        Err(refusal) => refusal,
    };
    let blocked = blocked_verdict(result, reason_code, reason);
    render(context.harness, &blocked, "blocked")
        .map(Err)
        .ok_or(HookDirectDefer::SavedDecision)
}

/// The card is filed: its ask counts, and the strip lists it. The review is shown, so its provider
/// caution counts against the session too (BP-T127).
pub(super) fn shown(
    context: &Context<'_>,
    result: &Object,
    call: Option<&Call>,
    place: Option<AskPlace>,
) {
    use crate::mcp_tool_policy_provider::hook;
    hook::count_shown(
        hook::session_id_of(context.harness, context.payload).as_deref(),
        hook::call_id_of(context.payload).as_deref(),
        result.get("reason_code").and_then(Value::as_str),
    );
    if let Some(call) = call.filter(|_| !silent(context, result)) {
        call.asked();
    }
    if let Some(place) = place {
        place.keep();
    }
}

#[cfg(all(test, unix))]
#[path = "hook_direct_saved_live_tests.rs"]
mod tests;
