//! Resident-owned ordering for a paused native PreToolUse review.
//!
//! This operation is deliberately a small, typed disposition plan.  The
//! daemon supplies the already-bound outcomes it has obtained from the other
//! native operations and executes only the returned action.  Keeping the
//! precedence here prevents a later queue or retry branch from accidentally
//! outranking a block or a saved decision.

use guard_command::hook_responses::{pre_tool, Object};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "hook-review-pause-v1";
pub(crate) const REUSE_FALLBACK_FEATURE: &str = "hook-review-pause-reuse-fallback-v1";
const REQUEST_SCHEMA: &str = "guard-hook-review-pause-request.v1";
const RESULT_SCHEMA: &str = "guard-hook-review-pause-result.v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    pub(crate) custom_blocked: bool,
    pub(crate) policy_binding_valid: bool,
    pub(crate) exact_command_blocked: bool,
    pub(crate) saved_decision: bool,
    pub(crate) custom_response: bool,
    pub(crate) reuse: Option<String>,
    pub(crate) containment_receipt_only: bool,
    pub(crate) package_response: bool,
    pub(crate) retry_peek: bool,
    #[serde(default)]
    pub(crate) include_reuse_fallback: bool,
}

pub(crate) fn evaluate(request: &Request) -> Result<Vec<u8>, String> {
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
        || request
            .reuse
            .as_deref()
            .is_some_and(|value| !matches!(value, "allowed" | "blocked" | "pending"))
    {
        return Err("hook_review_pause_payload_invalid".to_owned());
    }
    let action = disposition(request, request.retry_peek || request.reuse.is_some());
    let mut result = json!({"request_id": request.request_id, "action": action});
    if request.include_reuse_fallback && action == "reuse" {
        result["without_reuse"] = json!(disposition(request, false));
    }
    crate::resident_protocol::encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": result,
    }))
}

fn disposition(request: &Request, has_reuse: bool) -> &'static str {
    if request.custom_blocked {
        "custom_block"
    } else if !request.policy_binding_valid {
        "policy_binding"
    } else if request.exact_command_blocked {
        "exact_command_block"
    } else if request.saved_decision {
        "saved_decision"
    } else if request.custom_response {
        "custom_response"
    } else if has_reuse {
        "reuse"
    } else if request.containment_receipt_only {
        "containment"
    } else if request.package_response {
        "package_response"
    } else {
        "queue"
    }
}

/// Render a disposition that the pause planner has already selected.
/// Keeping the status marker beside the resident's precedence decision makes
/// saved, custom, and retry reuse responses use one canonical response shape.
pub(crate) fn render_response(harness: &str, verdict: &Object, status: &str) -> Value {
    let mut response = pre_tool(harness, verdict);
    response.insert("approval_reuse_status".to_owned(), json!(status));
    Value::Object(response)
}

pub(crate) fn containment_response(harness: &str, verdict: &Object) -> Object {
    let mut response = pre_tool(harness, verdict);
    // The sink needs the review marker to re-ask as the issued call.
    if verdict.get("policy_action").and_then(Value::as_str) == Some("review")
        && response.get("decision").and_then(Value::as_str) != Some("allow")
    {
        response.insert("policy_action".into(), json!("review"));
    }
    response
}

#[cfg(test)]
#[path = "hook_review_pause_op_tests.rs"]
mod tests;
