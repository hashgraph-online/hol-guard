//! Render the event fallback with the original harness and permission shape.
use super::{
    py_strip, unavailable_code, watch_continues, INVALID, REPAIR_REASON, UNAVAILABLE_REASON,
};
use serde_json::{json, Map, Value};

pub(super) fn response(
    harness: &str,
    event: &str,
    permission: bool,
    params: &Map<String, Value>,
) -> Result<Value, &'static str> {
    let normalized_harness = py_strip(harness).to_lowercase().replace('_', "-");
    if permission {
        if normalized_harness == "claude-code" {
            return Ok(json!({
                "guard_permission_passthrough": true,
                "hookSpecificOutput": {"hookEventName": "PermissionRequest"},
            }));
        }
        if let Some(reply) = crate::hook_direct::lifecycle::passthrough_permission_response(
            &normalized_harness,
            "PermissionRequest",
        ) {
            return Ok(reply);
        }
    }
    if watch_continues(event, params) {
        let reason_code = params
            .get("reason_code")
            .and_then(Value::as_str)
            .unwrap_or("native_hook_event_unavailable");
        return Ok(Value::Object(
            guard_command::hook_responses::recording_only_pre_tool(
                harness,
                reason_code,
                crate::hook_policy_fence_window_op::WATCH_REASON,
            ),
        ));
    }
    let restart_refused = params.get("failure_code").and_then(Value::as_str)
        == Some(crate::managed_resident::RESTART_CIRCUIT_OPEN);
    let reason = params
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or(if restart_refused {
            REPAIR_REASON
        } else {
            UNAVAILABLE_REASON
        });
    let reason_code = params
        .get("reason_code")
        .and_then(Value::as_str)
        .unwrap_or_else(|| unavailable_code(event));
    let prompt_reason = params
        .get("prompt_reason")
        .and_then(Value::as_str)
        .or_else(|| restart_refused.then_some(reason));
    guard_command::hook_responses::fail_closed::response(
        harness,
        event,
        reason,
        reason_code,
        prompt_reason,
    )
    .map(Value::Object)
    .map_err(|_| INVALID)
}
