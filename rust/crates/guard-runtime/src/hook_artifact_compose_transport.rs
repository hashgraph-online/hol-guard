//! The subset of composition queries accepted on the client transport.
//! Nullable fields must still be present to keep the digest stable.

use serde_json::{json, Value};

pub(super) fn transport() -> Value {
    let actions = guard_contracts::GuardAction::LATTICE.map(guard_contracts::GuardAction::as_str);
    json!({
        "request_schema": guard_contracts::HOOK_ARTIFACT_COMPOSE_REQUEST_SCHEMA,
        "timeout_seconds": 5,
        "max_request_bytes": 256 * 1024,
        "result_schema": guard_contracts::HOOK_ARTIFACT_COMPOSE_RESULT_SCHEMA,
        "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_FEATURE,
        "policy_tail": guard_contracts::HOOK_ARTIFACT_COMPOSE_POLICY_TAIL_FEATURE,
        "queries": {
            "package_firewall_entitlement": {
                "fields": [
                    "bundle_payload",
                    "connect_state",
                    "has_cloud_sync_profile",
                    "now",
                    "oauth_health",
                    "oauth_payload"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_PACKAGE_FIREWALL_ENTITLEMENT_FEATURE,
                "answer": {
                    "allowed": "boolean",
                    "reason": "string",
                    "tier": "string",
                    "upgrade_cta": "string?"
                }
            },
            "config_action": {
                "fields": [
                    "artifact",
                    "policy_config"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_FEATURE,
                "answer": {
                    "action": actions,
                    "auto_stop_events": "array"
                }
            },
            "saved_reuse": {
                "fields": [
                    "current_action",
                    "cursor_native_present",
                    "cursor_validation_reason",
                    "diagnostic_reason",
                    "diagnostic_stored_hash",
                    "integrity_failure",
                    "stored_action",
                    "stored_artifact_hash",
                    "stored_present",
                    "stored_validation_reason"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_FEATURE,
                "answer": {
                    "approval_reuse": "object",
                    "approval_reuse_source": "string?",
                    "policy_action": actions
                }
            },
            "trusted_override": {
                "fields": [
                    "claim_succeeded",
                    "policy_action",
                    "prior_reuse_reason_code",
                    "remembered_rule_rejected",
                    "stored_action",
                    "stored_present",
                    "stored_source",
                    "stored_validation_reason",
                    "token_validation_reason"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_FEATURE,
                "answer": {
                    "claim_required": "boolean",
                    "evidence": "object?",
                    "reason_code": "string?"
                }
            },
            "claimed_reuse": {
                "fields": [
                    "claimed_hash",
                    "claimed_package_approval_consumed",
                    "claimed_trusted_request_override",
                    "current_policy_action",
                    "package_reuse_saved_action",
                    "policy_action",
                    "post_claim_refresh_failed",
                    "prior_reuse",
                    "remembered_rule_rejected",
                    "token_validation_reason",
                    "workflow_authorization_claimed",
                    "workflow_capability_required"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_FEATURE,
                "answer": {
                    "approval_reuse": "object",
                    "approval_reuse_source": "string",
                    "evidence": "object",
                    "policy_action": actions,
                    "trusted_request_override_applied": "boolean",
                    "trusted_request_override_reason": "string?"
                }
            },
            "policy_lookup_select": {
                "fields": [
                    "lookups"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_POLICY_LOOKUP_FEATURE,
                "answer": {
                    "authority_revision": "integer",
                    "decision": "object?",
                    "ignored_local_integrity": "object?",
                    "trust_status": "object"
                }
            },
            "codex_live_allow_precheck": {
                "max_request_bytes": 4 * 1024 * 1024,
                "fields": [
                    "artifact_hash",
                    "authority_resolved",
                    "fresh_envelope",
                    "hook_event_name",
                    "previous_resolution_action",
                    "previous_status",
                    "request_id",
                    "resolution_action",
                    "row_request_id",
                    "stored_envelope"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_CODEX_LIVE_ALLOW_FEATURE,
                "answer": {
                    "review_required": "boolean",
                    "claimed_saved_allow_hash": "string?",
                    "claimed_approval_request_id": "string?"
                }
            },
            "codex_live_allow_settle": {
                "fields": [
                    "fresh_review"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_CODEX_LIVE_ALLOW_FEATURE,
                "answer": {
                    "fresh_allow_authorized": "boolean"
                }
            },
            "package_reuse_settle": {
                "fields": [
                    "approval_reuse_source",
                    "claim_saved_approval",
                    "current_action",
                    "evaluation_policy_action",
                    "reasons",
                    "stored_artifact_hash",
                    "stored_policy_action"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_PACKAGE_REUSE_FEATURE,
                "answer": {
                    "approval_reuse": "object?",
                    "approval_reuse_source": "string?",
                    "claim_disposition": "string?",
                    "evidence_appends": "array",
                    "policy_action": actions,
                    "reuse_applied": "boolean",
                    "reuse_evidence": "object?",
                    "revalidate_required": "boolean",
                    "saved_allow_applied": "boolean",
                    "settled_evidence_appends": "array"
                }
            },
            "package_firewall_access": {
                "fields": [
                    "entitlement",
                    "has_installed_managers",
                    "operation"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_PACKAGE_FIREWALL_ACCESS_FEATURE,
                "answer": {
                    "action_states": "object",
                    "available_actions": "array",
                    "block": "object",
                    "operation_allowed": "boolean?"
                }
            },
            "signal_composition": {
                "fields": [
                    "base_action",
                    "signals"
                ],
                "feature": guard_contracts::HOOK_ARTIFACT_COMPOSE_SIGNAL_COMPOSITION_FEATURE,
                "answer": {
                    "action": actions,
                    "reason": "string",
                    "downgraded": "boolean",
                    "upgraded": "boolean",
                    "normalization_reason_code": "string?",
                    "original_action": "string?"
                }
            }
        }
    })
}
