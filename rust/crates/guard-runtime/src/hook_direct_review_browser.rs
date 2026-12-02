//! BP-T163: the browser intent a reviewed hook browser call files with its
//! approval row, as the relay files it (`mcp_relay_decide_ask_row.rs`), so
//! the card shows the browser review and the queue groups it with the same
//! call made through the relay.
//!
//! Only a row bound to its exact-action token files the intent: the token
//! keeps the saved decision bound to the exact call, while a row without one
//! would let the intent pick the browser match key of a relay approval.

use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_command::mcp_tool_risk::evaluate_tool_risk;
use serde_json::{Map, Value};

/// The normalized intent, with its risk categories, for a browser MCP call;
/// `None` for any other call or one the normalizer does not recognize.
pub(crate) fn browser_intent(harness: &str, payload: &Map<String, Value>) -> Option<Value> {
    let call = hook_browser_mcp_call(harness, &Value::Object(payload.clone()))?;
    let categories = evaluate_tool_risk(&call.artifact, &call.arguments).ok()?;
    let Value::Object(arguments) = &call.arguments else {
        return None;
    };
    let mut intent = crate::mcp_proxy_projection::browser_intent(call.artifact, arguments)?;
    if let Value::Object(fields) = &mut intent {
        fields.insert(
            "risk_categories".to_owned(),
            Value::Array(categories.into_iter().map(Value::String).collect()),
        );
    }
    Some(intent)
}

/// The row's `risk_signals`: for a provider-caused review, the provider signals the hook's
/// floor held for this call, so the row names the provider as a relayed row does and allowing it
/// counts as an allow-through of that provider's reason. Empty for every other review.
pub(crate) fn review_signals(
    harness: &str,
    payload: &Map<String, Value>,
    result: &Map<String, Value>,
) -> Vec<String> {
    use crate::mcp_tool_policy_provider::{hook, PROVIDER_REVIEW_SOURCE};
    if result.get("reason_code").and_then(Value::as_str) != Some(PROVIDER_REVIEW_SOURCE) {
        return Vec::new();
    }
    hook::held_signals(
        hook::session_id_of(harness, payload).as_deref(),
        hook::call_id_of(payload).as_deref(),
    )
}

#[cfg(test)]
#[path = "hook_direct_review_browser_tests.rs"]
mod tests;
