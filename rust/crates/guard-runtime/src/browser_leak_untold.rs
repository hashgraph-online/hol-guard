//! Whether an answer told the agent nothing, because the call never reached the browser.
//!
//! The relay refuses a call nobody decided in time with a fixed sentence. The tool's own hook then
//! reports that refusal as the call's answer, or an answer with nothing in it. Neither holds
//! anything of the person's, so it says nothing about the browser behind the call.
//!
//! The whole answer is compared. One word more, a picture, a field that is not known here or no
//! answer at all counts as something the agent read.

use serde_json::Value;

use crate::mcp_relay_authority::{BLOCKED_CODE, UNDECIDED};

const MAX_DEPTH: usize = 6;

/// Whether `answer` is empty, or no more than the relay's refusal of an undecided call.
pub(super) fn tells_nothing(answer: &Value) -> bool {
    !answer.is_null() && nothing(answer, 0)
}

fn nothing(value: &Value, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        Value::Null => true,
        Value::String(text) => refusal(text),
        Value::Array(items) => items.iter().all(|item| nothing(item, depth + 1)),
        Value::Object(fields) => fields.iter().all(|(name, value)| match name.as_str() {
            "type" => value == "text",
            "isError" | "is_error" => value.is_boolean(),
            "code" => value == BLOCKED_CODE,
            "guardPolicyAction" => value == "block" || value == "require-reapproval",
            "content" | "text" | "error" | "message" | "result" | "data" | "approvalRequests"
            | "structuredContent" => nothing(value, depth + 1),
            _ => false,
        }),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

/// `text` alone, or as MCP clients print an error: `MCP error -32001: ` before it.
fn refusal(text: &str) -> bool {
    let text = text.trim();
    let text = text.strip_prefix("Error: ").unwrap_or(text);
    let coded = text
        .strip_prefix("MCP error ")
        .and_then(|rest| rest.strip_prefix(&BLOCKED_CODE.to_string()))
        .and_then(|rest| rest.strip_prefix(": "));
    let text = coded.unwrap_or(text);
    text.is_empty() || UNDECIDED.contains(&text)
}

#[cfg(test)]
#[path = "browser_leak_untold_tests.rs"]
mod tests;
