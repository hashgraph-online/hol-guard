//! The exact finite refusal vocabulary understood by the Python resident host.
use std::collections::BTreeSet;

use serde_json::{json, Value};

use crate::{
    NATIVE_APPROVAL_ERROR_CODES, NATIVE_COMMAND_CONTROL_ERROR_CODES,
    NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES,
};

// Some resident codes are valid internally but have not been admitted to the
// host refusal protocol. Retain the historical subsets, rather than widening
// the host authority boundary when generating its packaged catalog.
const APPROVAL_NOT_HOST_REFUSALS: &[&str] = &[
    "snapshot_digest_invalid",
    "snapshot_digest_mismatch",
    "snapshot_expiry_invalid",
    "snapshot_generation_downgrade",
    "snapshot_generation_invalid",
    "snapshot_generation_reused",
    "snapshot_integrity_invalid",
    "snapshot_integrity_mismatch",
    "snapshot_mode_invalid",
    "snapshot_policy_invalid",
    "snapshot_protocol_mismatch",
    "snapshot_rule_digest_mismatch",
    "snapshot_runtime_identity_mismatch",
    "snapshot_schema_mismatch",
    "snapshot_scope_invalid",
    "snapshot_serialization_failed",
    "snapshot_too_large",
    "snapshot_version_mismatch",
];

const LIFECYCLE_NOT_HOST_REFUSALS: &[&str] = &[
    "native_agent_network_disabled",
    "native_context_digest_invalid",
    "native_context_digest_invalid_json",
    "native_context_digest_schema_mismatch",
    "native_local_business_queue_unavailable",
    "native_local_business_summary_unavailable",
    "native_resident_not_serving",
    "native_workspace_review_authority_enrollment_invalid",
    "native_workspace_review_authority_expired",
    "native_workspace_review_authority_generation_invalid",
    "native_workspace_review_authority_generation_rollback",
    "native_workspace_review_authority_invalid",
    "native_workspace_review_authority_key_algorithm_unsupported",
    "native_workspace_review_authority_key_id_mismatch",
    "native_workspace_review_authority_missing",
    "native_workspace_review_authority_noncanonical",
    "native_workspace_review_authority_not_yet_valid",
    "native_workspace_review_authority_provenance_mismatch",
    "native_workspace_review_authority_revoked",
    "native_workspace_review_clock_rollback",
    "native_workspace_review_decision_authority_mismatch",
    "native_workspace_review_decision_binding_invalid",
    "native_workspace_review_decision_binding_mismatch",
    "native_workspace_review_decision_expired",
    "native_workspace_review_decision_invalid",
    "native_workspace_review_decision_noncanonical",
    "native_workspace_review_decision_not_yet_valid",
    "native_workspace_review_decision_provenance_mismatch",
    "native_workspace_review_decision_replay",
    "native_workspace_review_decision_replay_full",
    "native_workspace_review_decision_signature_invalid",
    "native_workspace_review_enrollment_required",
    "native_workspace_review_origin_invalid",
    "native_workspace_review_request_invalid",
    "native_workspace_review_request_missing",
    "native_workspace_review_request_noncanonical",
    "native_workspace_review_request_not_pending",
    "native_workspace_review_request_unavailable",
    "native_workspace_review_secure_state_invalid",
    "native_workspace_review_secure_state_unavailable",
];

const HOST_GENERIC_FAILURE_CODES: &[&str] = &[
    "native_approval_artifact_input_invalid",
    "native_approval_continuation_denied",
    "native_approval_deadline_expired",
    "native_approval_decoder_rejected",
    "native_approval_protocol_unsupported",
    "native_approval_receipt_binding_mismatch",
    "native_approval_request_invalid",
    "native_approval_runtime_unavailable",
    "native_approval_transport_failed",
];

fn project(
    source: &'static [&'static str],
    omitted: &'static [&'static str],
) -> Result<Vec<&'static str>, &'static str> {
    let source_set: BTreeSet<_> = source.iter().copied().collect();
    let omit_set: BTreeSet<_> = omitted.iter().copied().collect();
    if source_set.len() != source.len()
        || omit_set.len() != omitted.len()
        || !omit_set.is_subset(&source_set)
    {
        return Err("invalid native host refusal catalog");
    }
    Ok(source_set.difference(&omit_set).copied().collect())
}

/// Derive the packaged host-facing refusal vocabulary from the native contracts.
/// No runtime process is needed to load the packaged copy.
pub fn host_refusal_catalog() -> Result<Value, &'static str> {
    Ok(json!({
        "approval": project(NATIVE_APPROVAL_ERROR_CODES, APPROVAL_NOT_HOST_REFUSALS)?,
        "command_control": project(NATIVE_COMMAND_CONTROL_ERROR_CODES, &[])?,
        "generic": project(HOST_GENERIC_FAILURE_CODES, &[])?,
        "lifecycle": project(NATIVE_RESIDENT_LIFECYCLE_ERROR_CODES, LIFECYCLE_NOT_HOST_REFUSALS)?,
        "schema": "guard.native-host-refusal-catalog.v1",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_host_refusal_catalog_is_exact_native_projection() {
        let expected = format!(
            "{}\n",
            serde_json::to_string_pretty(&host_refusal_catalog().unwrap()).unwrap()
        );
        let packaged = include_str!(
            "../../../../src/codex_plugin_scanner/guard/contracts/data/runtime/host-refusal-codes.v1.json"
        );
        assert_eq!(packaged, expected);
    }
}
