//! The ask cap for a browser review the hook lane is about to file (BPN-T069).

use super::review_request::browser::HookLaunch;
use super::{blocked_verdict, render, Context, HookDirectDefer};
use crate::browser_live::{call::Call, hook};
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

/// The block that replaces the card of an ask past the cap, once the session is paused.
pub(super) fn over_cap(
    context: &Context<'_>,
    result: &Object,
    call: Option<&Call>,
) -> Result<Option<Value>, HookDirectDefer> {
    let cap = || crate::guard_config_load::browser_ask_cap(Path::new(context.guard_home));
    let Some((reason_code, reason)) = call.and_then(|call| call.over_cap(cap())) else {
        return Ok(None);
    };
    let blocked = blocked_verdict(result, reason_code, reason);
    render(context.harness, &blocked, "blocked")
        .map(Some)
        .ok_or(HookDirectDefer::SavedDecision)
}

#[cfg(all(test, unix))]
#[path = "hook_direct_saved_live_tests.rs"]
mod tests;
