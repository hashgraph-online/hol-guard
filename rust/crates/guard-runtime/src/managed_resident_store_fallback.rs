#![forbid(unsafe_code)]

//! Read-only requests that another install's resident predates, answered here.
//!
//! Two Guard installs can share one home, for example a CLI updated ahead of
//! the Desktop app's bundled runtime. The older install keeps the resident
//! while its own clients hold leases, so this client talks to a resident that
//! does not know the store methods added since. It answers those with
//! `native_guard_store_method_unknown`, and every command that needs one
//! fails until the other install updates too.
//!
//! This client answers those reads with its own runtime instead, inside a
//! transaction that is always rolled back. A snapshot already runs that way.
//! A plain read can write on the store connection (a pending rollup rebuild,
//! an expired pairing, outbox finalization); here that work is discarded, so
//! the read still returns what it would have and leaves the store unchanged,
//! and the resident that predates it does the write once it learns the
//! method. Writes, and the few reads that commit on a connection of their
//! own, stay with the resident: it owns the outbox wake-ups and write caches.

use std::time::Instant;

use guard_contracts::{
    GuardStoreRequestV1, GuardStoreResultV1, RunnerAuthorityRequestV1, GUARD_STORE_REQUEST_SCHEMA,
    RUNNER_AUTHORITY_RESULT_SCHEMA,
};
use serde_json::Value;

use crate::guard_store_op_kind::answerable_in_isolation;

const STORE_OPERATION: &str = "guard_store";
const STORE_RESULT_SCHEMA: &str = "guard-store-result.v1";
const INVALID_CODE: &str = "native_guard_store_invalid";
const METHOD_UNKNOWN: &str = "native_guard_store_method_unknown";

/// `response` from a resident of another runtime, or this runtime's answer
/// when that resident did not know a compatible read or refused the new
/// workspace fix verification write before doing any work.
pub(super) fn reply(payload: &[u8], response: Vec<u8>, deadline: Instant) -> Vec<u8> {
    let Ok(decoded) = crate::strict_json_value(&response) else {
        return response;
    };
    if let Some(answer) = answer_unknown_continuation_projection(payload, &decoded, deadline) {
        return answer;
    }
    if let Some(answer) = answer_legacy_review_event(payload, &decoded, deadline) {
        return answer;
    }
    if let Some(answer) = defer_unknown_fix_verification(payload, &decoded, deadline) {
        return answer;
    }
    if let Some(answer) = defer_unknown_headless_receipt(payload, &decoded, deadline) {
        return answer;
    }
    match answer_unknown_read(payload, &decoded, deadline) {
        Some(answer) => {
            crate::resident_diagnostics::note("client_state_foreign_store_read_local", 1);
            answer
        }
        None => response,
    }
}

/// An older foreign resident cannot answer the new verification methods.
/// Its exact bound unknown-method refusal permits a non-mutating compatibility
/// reply, never local execution of the write or an unbound preflight.
/// Uncertain or malformed responses remain errors.
fn defer_unknown_fix_verification(
    payload: &[u8],
    response: &Value,
    deadline: Instant,
) -> Option<Vec<u8>> {
    if Instant::now() >= deadline || !reports_unknown_method(response) {
        return None;
    }
    let envelope = crate::strict_json_value(payload).ok()?;
    if envelope["operation"] != STORE_OPERATION {
        return None;
    }
    let request: GuardStoreRequestV1 =
        serde_json::from_value(envelope.get("request")?.clone()).ok()?;
    let pending = request.method == "workspace_fix_verification_pending";
    if request.schema != GUARD_STORE_REQUEST_SCHEMA
        || (!pending && request.method != "verify_workspace_fix_proposals")
        || request.args.len() != (if pending { 2 } else { 3 })
        || !request
            .args
            .get("codebase_key")
            .is_some_and(Value::is_string)
        || !request
            .args
            .get("worktree_key")
            .is_some_and(Value::is_string)
        || (!pending && !request.args.get("now_ms").is_some_and(Value::is_i64))
    {
        return None;
    }
    let mut refusal: GuardStoreResultV1 = serde_json::from_value(response.clone()).ok()?;
    if refusal.schema != STORE_RESULT_SCHEMA
        || refusal.request_id != request.request_id
        || refusal.request_sha256 != crate::guard_store_op::request_digest(&request).ok()?
        || refusal.status != "error"
        || refusal.code != INVALID_CODE
        || refusal.payload != Some(serde_json::json!({"message": METHOD_UNKNOWN}))
        || refusal.outbox_generation.is_some()
        || Instant::now() >= deadline
    {
        return None;
    }
    refusal.status = "ok".to_owned();
    refusal.code = "ok".to_owned();
    // The same finite compatibility marker on both methods distinguishes
    // an authenticated foreign refusal from a real current native false.
    refusal.payload = Some(Value::from("workspace_fix_verification_unsupported"));
    serde_json::to_vec(&refusal).ok()
}

/// The caller may use the existing receipt write only after this authenticated
/// foreign owner refused the new method before starting any transaction.
fn defer_unknown_headless_receipt(
    payload: &[u8],
    response: &Value,
    deadline: Instant,
) -> Option<Vec<u8>> {
    if Instant::now() >= deadline || !reports_unknown_method(response) {
        return None;
    }
    let envelope = crate::strict_json_value(payload).ok()?;
    if envelope["operation"] != STORE_OPERATION {
        return None;
    }
    let request: GuardStoreRequestV1 =
        serde_json::from_value(envelope.get("request")?.clone()).ok()?;
    if request.schema != GUARD_STORE_REQUEST_SCHEMA
        || request.method != "record_headless_receipt"
        || request.args.len() != 4
        || !request.args.get("facts").is_some_and(Value::is_object)
        || !request
            .args
            .get("new_device_id")
            .is_some_and(Value::is_string)
        || !request.args.get("now").is_some_and(Value::is_string)
        || !request
            .args
            .get("event_queue_limit")
            .is_some_and(Value::is_i64)
    {
        return None;
    }
    let digest = crate::guard_store_op::request_digest(&request).ok()?;
    if !bound_cloud_cli_refusal(response, &request, &digest) || Instant::now() >= deadline {
        return None;
    }
    let mut refusal: GuardStoreResultV1 = serde_json::from_value(response.clone()).ok()?;
    refusal.status = "ok".to_owned();
    refusal.code = "ok".to_owned();
    refusal.payload = Some(Value::from("headless_receipt_unsupported"));
    serde_json::to_vec(&refusal).ok()
}

fn answer_unknown_read(payload: &[u8], response: &Value, deadline: Instant) -> Option<Vec<u8>> {
    if !reports_unknown_method(response) {
        return None;
    }
    let envelope = crate::strict_json_value(payload).ok()?;
    if envelope.get("operation").and_then(Value::as_str) != Some(STORE_OPERATION) {
        return None;
    }
    let request: GuardStoreRequestV1 =
        serde_json::from_value(envelope.get("request")?.clone()).ok()?;
    if request.method == "workspace_fix_verification_pending"
        || !answerable_in_isolation(&request.method)
    {
        // The new preflight accepts only its exact bound compatibility
        // refusal above; generic isolated read handling must not mask a
        // stale, malformed or unbound response.
        return None;
    }
    // The caller's digest covers the request as sent; the local busy wait
    // only gets the time that discovery and the resident exchange left.
    let request_sha256 = crate::guard_store_op::request_digest(&request).ok()?;
    // The new local CLI projection requires an exact refusal of its request.
    // Do not grant a second execution on stale or malformed foreign replies.
    // Older snapshot methods retain their established compatibility contract.
    if request.method == crate::guard_store_sync_state::fleet_posture_state::CLI_STATUS_METHOD
        && !bound_cloud_cli_refusal(response, &request, &request_sha256)
    {
        return None;
    }
    let left_ms = u64::try_from(
        deadline
            .saturating_duration_since(Instant::now())
            .as_millis(),
    )
    .unwrap_or(u64::MAX);
    if left_ms == 0 {
        return None;
    }
    let bounded = GuardStoreRequestV1 {
        busy_timeout_ms: request.busy_timeout_ms.min(left_ms),
        ..request
    };
    let answer = crate::guard_store_op::evaluate_isolated_read(&bounded).ok()?;
    let mut answer = crate::strict_json_value(&answer).ok()?;
    answer
        .as_object_mut()?
        .insert("request_sha256".to_owned(), Value::from(request_sha256));
    serde_json::to_vec(&answer).ok()
}

fn bound_cloud_cli_refusal(
    response: &Value,
    request: &GuardStoreRequestV1,
    request_sha256: &str,
) -> bool {
    let Ok(refusal) = serde_json::from_value::<GuardStoreResultV1>(response.clone()) else {
        return false;
    };
    refusal.schema == STORE_RESULT_SCHEMA
        && refusal.request_id == request.request_id
        && refusal.request_sha256 == request_sha256
        && refusal.status == "error"
        && refusal.code == INVALID_CODE
        && refusal.payload == Some(serde_json::json!({"message": METHOD_UNKNOWN}))
        && refusal.outbox_generation.is_none()
}

fn reports_unknown_method(response: &Value) -> bool {
    response["schema"] == STORE_RESULT_SCHEMA
        && response["status"] == "error"
        && response["code"] == INVALID_CODE
        && response["payload"]["message"] == METHOD_UNKNOWN
}

fn answer_unknown_continuation_projection(
    payload: &[u8],
    response: &Value,
    deadline: Instant,
) -> Option<Vec<u8>> {
    use crate::runner_authority_op::{evaluate_runner_authority, request_digest, ERR_KIND};

    if response["schema"] != RUNNER_AUTHORITY_RESULT_SCHEMA
        || response["status"] != "error"
        || response["code"] != ERR_KIND
        || Instant::now() >= deadline
    {
        return None;
    }
    let envelope = crate::strict_json_value(payload).ok()?;
    if envelope["operation"] != "runner_authority" {
        return None;
    }
    let request: RunnerAuthorityRequestV1 =
        serde_json::from_value(envelope.get("request")?.clone()).ok()?;
    // This projection has no store or delivery effects. A foreign resident
    // that predates it can still own the home and all of its write operations.
    if !matches!(
        request.kind.as_str(),
        "continuation_replay_plan"
            | "continuation_replay_source_plan"
            | "continuation_request_offer"
            | "continuation_resolution_copy"
            | "continuation_offer_target"
            | "continuation_store_coordinate"
    ) || response["request_id"] != request.request_id
        || response["request_sha256"] != request_digest(&request).ok()?
    {
        return None;
    }
    evaluate_runner_authority(&request).ok()
}

// Re-decode the authenticated row when an older resident returned the event
// before it supplied all continuation and terminal evidence fields.
fn answer_legacy_review_event(
    payload: &[u8],
    response: &Value,
    deadline: Instant,
) -> Option<Vec<u8>> {
    use crate::runner_authority_op::{evaluate_runner_authority, request_digest};

    let event = response["payload"]["event"].as_object()?;
    if response["schema"] != RUNNER_AUTHORITY_RESULT_SCHEMA
        || response["status"] != "ok"
        || response["code"] != "ok"
        || (event.contains_key("continuation_snapshot") && event.contains_key("terminal_fields"))
        || Instant::now() >= deadline
    {
        return None;
    }
    let envelope = crate::strict_json_value(payload).ok()?;
    if envelope["operation"] != "runner_authority" {
        return None;
    }
    let request: RunnerAuthorityRequestV1 =
        serde_json::from_value(envelope.get("request")?.clone()).ok()?;
    if request.kind != "review_event_decode"
        || response["request_id"] != request.request_id
        || response["request_sha256"] != request_digest(&request).ok()?
        || Instant::now() >= deadline
    {
        return None;
    }
    evaluate_runner_authority(&request).ok()
}

#[cfg(test)]
#[path = "managed_resident_store_fallback_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "managed_resident_store_fallback_fix_verify_tests.rs"]
mod fix_verify_tests;

#[cfg(test)]
#[path = "managed_resident_store_fallback_headless_tests.rs"]
mod headless_tests;
