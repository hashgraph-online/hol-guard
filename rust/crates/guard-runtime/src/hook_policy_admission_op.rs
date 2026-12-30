//! Resident-owned explanation for a hook policy admission failure.
//!
//! The hook route still waits for the publisher's acknowledgement in Python,
//! but the decision about which recovery posture to communicate and whether
//! another ACK should be awaited belongs to the Rust control plane. This
//! operation accepts only bounded, privacy-safe failure state and returns the
//! fixed user-facing reason and wait posture.

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::hook_workspace_convergence::DirectWorkspaceStep;
use crate::resident_protocol::encode_response;

pub(crate) const HOOK_POLICY_ADMISSION_FEATURE: &str = "hook-policy-admission-v1";
pub(crate) const DIRECT_WORKSPACE_CONVERGENCE_FEATURE: &str =
    "hook-workspace-direct-convergence-v1";
pub(crate) const CLI_COMMAND: &str = "hook-policy-admission";
const REQUEST_SCHEMA: &str = "guard-hook-policy-admission-request.v1";
pub(crate) const RESULT_SCHEMA: &str = "guard-hook-policy-admission-result.v1";
const RESIDENT_FAIL_FAST_STREAK: u64 = 4;

const POLICY_SOURCE_FENCE_ERROR: &str = "native_business_source_mutation_in_progress";
const PERSISTENT_ERROR: &str = "native_command_program_binding_mismatch";
const PREFIX: &str = "HOL Guard could not prepare the native policy safely.";

// Keep the publication retry posture beside the daemon's policy-admission
// explanation. The Python worker only transports the publisher state here.
pub(crate) const TRANSIENT_PUBLICATION_ERRORS: [&str; 12] = [
    "native_policy_snapshot_resident_changed",
    "native_approval_authority_busy",
    "native_resident_restart_budget_busy",
    "native_command_control_mutation_in_progress",
    "native_command_control_authority_not_current",
    "native_command_control_binding_changed",
    "native_command_pack_projection_changed",
    "native_business_source_mutation_in_progress",
    "native_business_source_binding_changed",
    "native_local_cli_revision_changed",
    "native_provider_catalog_changed",
    // Another publisher of this home holds the generation lock. The publisher
    // retries; a hook that runs out of time first still stops the call.
    "native_policy_snapshot_generation_lock_timeout",
];
const SNAPSHOT_EXPIRY_ERROR: &str = "native_policy_snapshot_expired";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookPolicyAdmissionRequestV1 {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    #[serde(default)]
    pub(crate) last_error: Option<String>,
    #[serde(default)]
    pub(crate) resident_failure_streak: Option<u64>,
    #[serde(default)]
    pub(crate) direct_workspace_step: Option<DirectWorkspaceStep>,
}

fn resident_class_error(code: &str) -> bool {
    code.starts_with("native_client_")
        || code.starts_with("native_frame_")
        || code.starts_with("native_resident_")
        || code == "native_resident_start_in_progress"
        || code == "native_resident_restart_budget_busy"
}

pub(crate) fn reason(last_error: Option<&str>, resident_failure_streak: u64) -> String {
    const RETRY: &str = "This is usually temporary. Retry this action.";
    const UNSURE: &str = "Retry once. If this comes back, ask the user to run `hol-guard doctor`.";
    const REPAIR: &str = "Guard's installed files disagree, so retrying will not clear it. Ask the user to run `hol-guard doctor`.";
    const RESIDENT_DOWN: &str = "Guard's native runtime is not answering. Retry once more; if it still fails, ask the user to run `hol-guard repair` in a terminal.";

    let Some(code) = last_error.filter(|code| !code.trim().is_empty()) else {
        return format!("{PREFIX} {RETRY}");
    };
    if code == POLICY_SOURCE_FENCE_ERROR {
        return "Guard is finishing a policy update; this action was not run. Retry after 8 seconds.".to_owned();
    }
    let advice =
        if resident_class_error(code) && resident_failure_streak >= RESIDENT_FAIL_FAST_STREAK {
            RESIDENT_DOWN
        } else if code == PERSISTENT_ERROR {
            REPAIR
        } else if waits_for_ack(Some(code), resident_failure_streak) {
            RETRY
        } else {
            // Nothing here says that waiting clears it.
            UNSURE
        };
    format!("{PREFIX} {code}. {advice}")
}

pub(crate) fn waits_for_ack(last_error: Option<&str>, resident_failure_streak: u64) -> bool {
    let Some(code) = last_error.filter(|code| !code.trim().is_empty()) else {
        return true;
    };
    TRANSIENT_PUBLICATION_ERRORS.contains(&code)
        || code == SNAPSHOT_EXPIRY_ERROR
        || (resident_class_error(code) && resident_failure_streak < RESIDENT_FAIL_FAST_STREAK)
}

/// The publisher's last error, where its code is safe to repeat, and how often
/// the resident failed in a row.
fn failure(state: &Map<String, Value>) -> (Option<&str>, u64) {
    let last_error = state
        .get("last_error")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|code| {
            !code.is_empty()
                && code.len() <= 128
                && code.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-=,:?".contains(&byte)
                })
        });
    let streak = state
        .get("resident_failure_streak")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    (last_error, streak)
}

fn resident_is_down(last_error: Option<&str>, streak: u64) -> bool {
    streak >= RESIDENT_FAIL_FAST_STREAK
        && last_error.is_some_and(|code| {
            resident_class_error(code)
                || guard_contracts::NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES.contains(&code)
        })
}

/// Whether waiting is expected to clear this failure: the publisher failed
/// with nothing, or with an error this module knows to pass. Any other error
/// may take a repair, also one that is new here or not safe to repeat.
pub(crate) fn clears_by_waiting(state: &Map<String, Value>) -> bool {
    let (last_error, streak) = failure(state);
    let unnamed = match state.get("last_error") {
        None | Some(Value::Null) => false,
        Some(Value::String(code)) => last_error.is_none() && !code.trim().is_empty(),
        Some(_) => true,
    };
    !unnamed && waits_for_ack(last_error, streak) && !resident_is_down(last_error, streak)
}

/// Render the publisher's failure directly in the daemon. Calling the
/// evaluator resident to report that it is unreachable can spend the
/// remainder of this hook's budget.
pub(crate) fn daemon_reason(state: &Map<String, Value>) -> String {
    if state.get("repairing") == Some(&Value::Bool(true)) {
        return "Guard is repairing itself; this action was not run. Retry after 20 seconds."
            .to_owned();
    }
    let (last_error, streak) = failure(state);
    if resident_is_down(last_error, streak) {
        return format!("{PREFIX} The native runtime is not answering. Retry once more; if it still fails, ask the user to run `hol-guard repair` in a terminal.");
    }
    reason(last_error, streak)
}

pub(crate) fn evaluate(request: &HookPolicyAdmissionRequestV1) -> Result<Vec<u8>, String> {
    validate_request(request)?;
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": admission_result(request)?,
    }))
}

fn validate_request(request: &HookPolicyAdmissionRequestV1) -> Result<(), String> {
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
        || request
            .last_error
            .as_ref()
            .is_some_and(|code| code.len() > 128)
        || request
            .last_error
            .as_ref()
            .is_some_and(|code| code.chars().any(|character| character.is_control()))
        || request.resident_failure_streak.unwrap_or(0) > 1_000_000
    {
        return Err("hook_policy_admission_payload_invalid".to_owned());
    }
    Ok(())
}

fn admission_result(request: &HookPolicyAdmissionRequestV1) -> Result<Value, String> {
    if let Some(step) = &request.direct_workspace_step {
        return Ok(json!({
            "request_id": request.request_id,
            "workspace_step": step.response()?,
        }));
    }
    Ok(json!({
        "request_id": request.request_id,
        "reason": reason(request.last_error.as_deref(), request.resident_failure_streak.unwrap_or(0)),
        "wait_for_ack": waits_for_ack(request.last_error.as_deref(), request.resident_failure_streak.unwrap_or(0)),
    }))
}

/// Answer the same bounded posture query without an existing resident.
pub(crate) fn cli(input: &[u8]) -> Result<Value, String> {
    const MAX_INPUT_BYTES: usize = 64 * 1024;
    if input.len() > MAX_INPUT_BYTES {
        return Err("hook_policy_admission_request_too_large".to_owned());
    }
    let request: HookPolicyAdmissionRequestV1 = serde_json::from_slice(input)
        .map_err(|_| "hook_policy_admission_request_invalid".to_owned())?;
    validate_request(&request)?;
    Ok(json!({
        "schema": RESULT_SCHEMA,
        "result": admission_result(&request)?,
    }))
}

#[cfg(test)]
#[path = "hook_policy_admission_op_tests.rs"]
mod tests;
