//! The Always allow a person gave for text on its way from one place to one site, read when the
//! same pair is held again (`browser_leak_key.rs`).
//!
//! It answers only for the text. What Guard would have said to the call without it comes back, so
//! a site nobody approved is still asked about. It is read after a custom block and the exact
//! call's saved decision, because a block always wins over an allow.

use super::{admit_if_accepted, answer_once, lookup, render, site_grant, Context, HookDirectDefer};
use crate::browser_leak::{hook, REASON_CODE};
use guard_command::hook_responses::Object;
use rusqlite::Connection;
use serde_json::{json, Value};

/// What is left of the call's review once the saved pairs are taken out, or nothing when they
/// change nothing. A key that cannot be read allows nothing.
pub(super) fn settled(
    context: &Context<'_>,
    connection: &Connection,
    result: &Object,
) -> Option<Object> {
    if result.get("reason_code").and_then(Value::as_str) != Some(REASON_CODE) {
        return None;
    }
    let allowed = |key: &str| {
        lookup::policy_lookup(context, connection, key, None)
            .is_ok_and(|found| site_grant::covers(&found, key))
    };
    let payload = Value::Object(context.payload.clone());
    let left = hook::without_allowed(context.harness, &payload, allowed)?;
    match serde_json::to_value(left) {
        Ok(Value::Object(left)) => Some(left),
        _ => None,
    }
}

/// The answer to the call with `left` in place of its review: an allow when nothing but the text
/// held it, and otherwise what the review that is left gets.
pub(super) fn answer(
    context: &Context<'_>,
    mut parsed: Value,
    left: Object,
) -> Result<Value, HookDirectDefer> {
    if !matches!(
        left.get("minimum_action").and_then(Value::as_str),
        Some("allow" | "warn")
    ) {
        parsed["result"] = Value::Object(left);
        let edge = serde_json::to_vec(&parsed).map_err(|_| HookDirectDefer::SavedDecision)?;
        return answer_once(&edge, context, true);
    }
    let mut allowed = left;
    for key in ["decision", "minimum_action", "policy_action"] {
        allowed.insert(key.to_owned(), json!("allow"));
    }
    let response =
        render(context.harness, &allowed, "accepted").ok_or(HookDirectDefer::SavedDecision)?;
    admit_if_accepted(context, &response, true);
    parsed["harness_response"] = response;
    Ok(parsed)
}

#[cfg(all(test, unix))]
#[path = "hook_direct_leaving_tests.rs"]
mod tests;
