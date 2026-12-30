//! Resident-owned stateful effects for a paused native `PreToolUse` review.
//!
//! `hook_review_pause` chooses the disposition.  This operation owns the
//! state-changing handoff that follows that choice.  The Python hook carries
//! the already shaped GuardStore request as transport data, while the
//! resident validates the action/method pairing and runs the store call in its
//! normal transaction and outbox-finalization path.

use guard_contracts::{GuardStoreRequestV1, GuardStoreResultV1};
use serde::Deserialize;
use serde_json::{json, Map, Value};

pub(crate) const FEATURE: &str = "hook-review-pause-effect-v1";
pub(crate) const METHOD: &str = "hook_review_pause_effect";
const REQUEST_SCHEMA: &str = "guard-hook-review-pause-effect-request.v1";
pub(crate) const RESULT_SCHEMA: &str = "guard-hook-review-pause-effect-result.v1";

pub(crate) const ACTIONS: &[&str] = &[
    "custom_block",
    "policy_binding",
    "exact_command_block",
    "saved_decision",
    "custom_response",
    "reuse",
    "containment",
    "package_response",
    "queue",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    pub(crate) action: String,
    #[serde(default)]
    pub(crate) store: Option<GuardStoreRequestV1>,
}

/// The store method and arguments carried by the GuardStore bridge method.
pub(crate) struct StoreEffect<'a> {
    pub(crate) method: &'a str,
    pub(crate) args: &'a Map<String, Value>,
}

pub(crate) fn validate_action(action: &str) -> Result<(), &'static str> {
    ACTIONS
        .contains(&action)
        .then_some(())
        .ok_or("native_hook_review_pause_effect_invalid")
}

/// Validate the stateful method selected for a pause disposition.
pub(crate) fn validate_store_method(action: &str, method: &str) -> Result<(), &'static str> {
    validate_action(action)?;
    let valid = match action {
        "reuse" => matches!(
            method,
            "settle_native_review_reuse"
                | crate::hook_review_reuse_completion::METHOD
                | "settle_claimed_native_review"
                | "record_native_review_admission"
                | "record_native_admitted_call"
        ),
        "queue" => matches!(method, "queue_native_review" | "queue_bound_bash_review"),
        "saved_decision" | "custom_response" | "package_response" => {
            matches!(
                method,
                "record_native_review_admission" | "record_native_admitted_call"
            )
        }
        _ => false,
    };
    valid
        .then_some(())
        .ok_or("native_hook_review_pause_effect_method_invalid")
}

/// Unpack the GuardStore bridge request used by the existing store transport.
pub(crate) fn store_effect<'a>(
    args: &'a Map<String, Value>,
) -> Result<StoreEffect<'a>, &'static str> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or("native_hook_review_pause_effect_invalid")?;
    let method = args
        .get("method")
        .and_then(Value::as_str)
        .ok_or("native_hook_review_pause_effect_invalid")?;
    validate_store_method(action, method)?;
    let effect_args = args
        .get("args")
        .and_then(Value::as_object)
        .ok_or("native_hook_review_pause_effect_invalid")?;
    Ok(StoreEffect {
        method,
        args: effect_args,
    })
}

pub(crate) fn evaluate(
    request: &Request,
    owner: Option<&crate::policy_store::PolicySnapshotStore>,
) -> Result<Vec<u8>, String> {
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
    {
        return Err("native_hook_review_pause_effect_payload_invalid".to_owned());
    }
    validate_action(&request.action).map_err(str::to_owned)?;
    let stateful = matches!(
        request.action.as_str(),
        "saved_decision" | "custom_response" | "package_response" | "reuse" | "queue"
    );
    if stateful != request.store.is_some() {
        return Err("native_hook_review_pause_effect_store_invalid".to_owned());
    }
    let (payload, generation) = if let Some(store_request) = &request.store {
        validate_store_method(&request.action, &store_request.method).map_err(str::to_owned)?;
        let Some(owner) = owner else {
            return Err("native_policy_snapshot_unavailable".to_owned());
        };
        let reply = crate::guard_store_op::evaluate_guard_store_request_with_owner(
            store_request,
            Some(owner),
        )?;
        let result: GuardStoreResultV1 = serde_json::from_slice(&reply)
            .map_err(|_| "native_hook_review_pause_effect_result_invalid")?;
        if result.schema != guard_contracts::GUARD_STORE_RESULT_SCHEMA
            || result.request_id != store_request.request_id
            || result.status != "ok"
            || result.code != "ok"
        {
            return Err(result.code);
        }
        (
            result.payload.unwrap_or(Value::Null),
            result.outbox_generation,
        )
    } else {
        (Value::Null, None)
    };
    crate::resident_protocol::encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "action": request.action,
            "payload": payload,
            "outbox_generation": generation,
        },
    }))
}

#[cfg(test)]
#[path = "hook_review_pause_effect_op_tests.rs"]
mod tests;
