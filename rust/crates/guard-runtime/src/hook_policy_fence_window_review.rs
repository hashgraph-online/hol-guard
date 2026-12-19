//! Native decisions for hook review retries.

use std::io::Read;

use serde_json::{json, Value};

use crate::resident_protocol::encode_response;

use super::{
    plan_wait, register_attempt, HookPolicyFenceWindowRequestV1, CONTROL_BINDING_REFRESH_ERROR,
    CONTROL_MUTATION_REFRESH_ERROR, POLICY_SOURCE_FENCE_ERROR, REQUEST_SCHEMA, RESULT_SCHEMA,
    SNAPSHOT_NOT_CURRENT_ERROR,
};

pub(super) fn evaluate(request: &HookPolicyFenceWindowRequestV1) -> Result<Vec<u8>, String> {
    let decision = review_retry_decision(request, false)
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

/// Decide whether to republish a rejected binding when the resident does not
/// support the review planner. This command never registers a fence attempt.
pub(crate) fn run_refresh_command(reader: impl Read) -> Result<Vec<u8>, String> {
    const MAX_REQUEST_BYTES: u64 = 8 * 1024;
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "hook_review_refresh_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("hook_review_refresh_request_too_large".to_owned());
    }
    let request: HookPolicyFenceWindowRequestV1 = serde_json::from_slice(&bytes)
        .map_err(|_| "hook_review_refresh_request_invalid".to_owned())?;
    if request.schema != REQUEST_SCHEMA {
        return Err("hook_review_refresh_request_invalid".to_owned());
    }
    let decision =
        review_retry_decision(&request, true).unwrap_or_else(|| json!({"decision": "unavailable"}));
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "decision": decision,
        },
    }))
}

fn review_retry_decision(
    request: &HookPolicyFenceWindowRequestV1,
    legacy_refresh_only: bool,
) -> Option<Value> {
    let failure = request.failure_code.as_deref()?;
    let event = request.event_name.as_deref();
    let pre_admission = request.action == "review_decide"
        && matches!(event, Some("PreToolUse" | "UserPromptSubmit"));
    let post_tool_snapshot = request.action == "review_post_tool_decide"
        && event == Some("PostToolUse")
        && failure == SNAPSHOT_NOT_CURRENT_ERROR;
    if !legacy_refresh_only && failure == POLICY_SOURCE_FENCE_ERROR && pre_admission {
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
    // A republish after an older resident rejected pre-tool admission can
    // acquire a binding even if the worker did not have an ACK to start with.
    let legacy_pre_admission = legacy_refresh_only && pre_admission;
    let can_refresh = refreshable
        && !request.refreshed_once
        && request.publisher_enabled
        && (request.snapshot_present || legacy_pre_admission)
        && request.remaining_ms.unwrap_or(0) > 0
        && (pre_admission || post_tool_snapshot)
        && (failure == SNAPSHOT_NOT_CURRENT_ERROR
            || request.snapshot_enforcing
            || legacy_pre_admission);
    if can_refresh {
        let replacement_mode = if failure == SNAPSHOT_NOT_CURRENT_ERROR {
            "any_acknowledged"
        } else {
            "enforce"
        };
        return Some(json!({
            "decision": "refresh",
            "generation": request.generation,
            "replacement_mode": replacement_mode,
        }));
    }
    Some(json!({"decision": "unavailable"}))
}

#[cfg(test)]
mod tests {
    use super::{evaluate_binding, run_refresh_command, HookPolicyFenceWindowRequestV1};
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

    #[test]
    fn standalone_refresh_only_retries_pre_admission_or_superseded_post_tool() {
        let mut request = json!({
            "schema": "guard-hook-policy-fence-window-request.v1",
            "request_id": "review-retry",
            "guard_home": "/synthetic/review-refresh",
            "action": "review_decide",
            "event_name": "PreToolUse",
            "failure_code": "native_command_control_authority_not_current",
            "remaining_ms": 100,
            "publisher_enabled": true,
        });
        let decision = |request: &Value| {
            let bytes = serde_json::to_vec(request).unwrap();
            let reply = run_refresh_command(bytes.as_slice()).unwrap();
            let reply: Value = serde_json::from_slice(&reply).unwrap();
            assert_eq!(reply["result"]["request_id"], request["request_id"]);
            reply["result"]["decision"]["decision"].clone()
        };
        assert_eq!(decision(&request), "refresh");
        request["failure_code"] = json!("native_business_source_mutation_in_progress");
        assert_eq!(decision(&request), "unavailable");
        request["failure_code"] = json!("native_command_control_authority_not_current");
        request["action"] = json!("review_post_tool_decide");
        request["event_name"] = json!("PostToolUse");
        request["snapshot_present"] = json!(true);
        assert_eq!(decision(&request), "unavailable");
        request["failure_code"] = json!("native_policy_snapshot_not_current");
        assert_eq!(decision(&request), "refresh");
        request["refreshed_once"] = json!(true);
        assert_eq!(decision(&request), "unavailable");
        request["refreshed_once"] = json!(false);
        request["remaining_ms"] = json!(0);
        assert_eq!(decision(&request), "unavailable");
    }
}
