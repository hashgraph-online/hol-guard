//! Resident decisions for hook review retries.

use serde_json::{json, Value};

use crate::resident_protocol::encode_response;

use super::{
    plan_wait, register_attempt, HookPolicyFenceWindowRequestV1, CONTROL_BINDING_REFRESH_ERROR,
    CONTROL_MUTATION_REFRESH_ERROR, POLICY_SOURCE_FENCE_ERROR, RESULT_SCHEMA,
    SNAPSHOT_NOT_CURRENT_ERROR,
};

pub(super) fn evaluate(request: &HookPolicyFenceWindowRequestV1) -> Result<Vec<u8>, String> {
    let decision = review_retry_decision(request)
        .ok_or_else(|| "hook_policy_fence_window_review_payload_invalid".to_owned())?;
    if let Some(attempt_budget_ms) = decision["poll"]["attempt_budget_ms"].as_u64() {
        register_attempt(request, attempt_budget_ms);
    }
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "decision": decision,
        },
    }))
}

pub(super) fn evaluate_binding(
    request: &HookPolicyFenceWindowRequestV1,
) -> Result<Vec<u8>, String> {
    let bound = match request.fenced {
        Some(true) => true,
        Some(false) | None => {
            request.binding_before.is_some()
                && request.binding_after.is_some()
                && request.binding_before == request.binding_after
        }
    };
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "binding": {"bound": bound},
        },
    }))
}

fn review_retry_decision(request: &HookPolicyFenceWindowRequestV1) -> Option<Value> {
    let failure = request.failure_code.as_deref()?;
    let event = request.event_name.as_deref();
    let pre_admission = request.action == "review_decide"
        && matches!(event, Some("PreToolUse" | "UserPromptSubmit"));
    let post_tool_snapshot = request.action == "review_post_tool_decide"
        && event == Some("PostToolUse")
        && failure == SNAPSHOT_NOT_CURRENT_ERROR;
    if failure == POLICY_SOURCE_FENCE_ERROR && pre_admission {
        let poll = plan_wait(
            request.elapsed_ms.unwrap_or(8_000),
            request.remaining_ms.unwrap_or(0),
        );
        return Some(json!({
            "decision": "wait",
            "poll": poll,
        }));
    }
    let refreshable = matches!(
        failure,
        SNAPSHOT_NOT_CURRENT_ERROR | CONTROL_BINDING_REFRESH_ERROR | CONTROL_MUTATION_REFRESH_ERROR
    );
    let can_refresh = refreshable
        && !request.refreshed_once
        && request.publisher_enabled
        && request.snapshot_present
        && request.remaining_ms.unwrap_or(0) > 0
        && (pre_admission || post_tool_snapshot)
        && (failure == SNAPSHOT_NOT_CURRENT_ERROR || request.snapshot_enforcing);
    if can_refresh {
        return Some(json!({
            "decision": "refresh",
            "generation": request.generation,
        }));
    }
    Some(json!({"decision": "unavailable"}))
}

#[cfg(test)]
mod tests {
    use super::{evaluate_binding, HookPolicyFenceWindowRequestV1};
    use serde_json::{json, Value};

    fn request(before: Value, after: Value) -> HookPolicyFenceWindowRequestV1 {
        serde_json::from_value(json!({
            "schema": "guard-hook-policy-fence-window-request.v1",
            "request_id": "review-binding",
            "guard_home": "/synthetic/review-binding",
            "action": "review_bind",
            "fenced": false,
            "binding_before": before,
            "binding_after": after,
        }))
        .expect("valid review-binding request")
    }

    #[test]
    fn binding_requires_an_unchanged_unleased_token() {
        let same = request(
            json!([1, "committed", "digest-a"]),
            json!([1, "committed", "digest-a"]),
        );
        let changed = request(
            json!([1, "committed", "digest-a"]),
            json!([2, "committed", "digest-b"]),
        );
        let first: Value = serde_json::from_slice(&evaluate_binding(&same).unwrap()).unwrap();
        let second: Value = serde_json::from_slice(&evaluate_binding(&changed).unwrap()).unwrap();
        assert_eq!(first["result"]["binding"], json!({"bound": true}));
        assert_eq!(second["result"]["binding"], json!({"bound": false}));
    }
}
