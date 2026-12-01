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
pub(super) fn browser_intent(harness: &str, payload: &Map<String, Value>) -> Option<Value> {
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

#[cfg(test)]
#[path = "hook_direct_review_browser_tests.rs"]
mod tests;
