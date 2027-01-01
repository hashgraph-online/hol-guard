//! Which store transaction each `GuardStore` method runs in.

use crate::guard_store_connect as connect;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Read,
    /// Several reads inside one deferred transaction for a consistent view.
    Snapshot,
    Write,
}

/// Reads that commit, or take the write lock, on a connection of their own,
/// or that checkpoint the store; a rolled-back transaction cannot contain them.
pub(crate) const SELF_COMMITTING_READS: &[&str] = &[
    "settle_claimed_native_allow",
    "settle_claimed_native_review",
    "select_claimed_native_review",
    "finish_claimed_native_review",
    "codex_live_allow_authority",
    "prepare_codex_live_decision",
    "complete_codex_live_decision",
    "complete_codex_live_review",
    "record_codex_live_completion",
    "run_storage_housekeeping",
    // Opens a broker session in the resident; never answered in isolation.
    crate::guard_store_egress_session::METHOD,
    // Commits the answer itself, then replays the held effect outside the
    // transaction.
    crate::guard_store_effect_ops::ANSWER_METHOD,
    // Checks the presence assertion and pins the key in one transaction of
    // its own.
    crate::guard_store_presence_ops::ENROLL_METHOD,
    // Spend the presence challenge, then drive the capability store's own
    // plan and commit, each in a transaction of its own.
    crate::guard_store_mission_grants::ISSUE_METHOD,
    crate::guard_store_mission_grants::REVOKE_METHOD,
];

/// Whether a call can run inside a transaction that is always rolled back
/// and still give the answer the resident would: every snapshot, and every
/// read whose writes all go through the store connection.
pub(crate) fn answerable_in_isolation(method: &str) -> bool {
    // The new summary must use the original resident reads if a foreign
    // owner does not know it. Never widen that to local isolated execution.
    if method == crate::guard_store_state_ops::assessment_summary::METHOD {
        return false;
    }
    match method_kind(method) {
        Some(Kind::Snapshot) => true,
        Some(Kind::Read) => !SELF_COMMITTING_READS.contains(&method),
        _ => false,
    }
}

pub(crate) fn method_kind(method: &str) -> Option<Kind> {
    Some(match method {
        "review_event_outbox_status"
        | "list_ready_review_events"
        | "list_review_event_snapshots"
        | "get_review_event_oauth_binding"
        | "count_recoverable_unbound_review_events"
        | "list_pending_review_request_ids"
        | "command_activity_by_request_correlation"
        | "is_exact_command_activity_pre_replay"
        | "command_activity_rollups_are_reconciled"
        | "count_command_shadow_observations"
        | "get_guard_session"
        | "list_guard_sessions"
        | "list_events_after"
        | "list_events"
        | "get_managed_install"
        | "get_managed_install_revision"
        | "list_managed_installs"
        | "list_cloud_exceptions"
        | "get_guard_operation"
        | "list_guard_operations"
        | "get_guard_operation_for_approval_request"
        | "get_read_state"
        | "get_sync_payload"
        | "native_workspace_review_replay_marker"
        | "native_workspace_review_replay_scan"
        | "workspace_review_enrollment_due"
        | "fleet_posture_cached_diagnostics"
        | "fleet_posture_cached_runtimes"
        | "stored_fleet_posture_hash_key"
        | "cloud_review_settings_state"
        | "worker_refresh_status"
        | "repair_self_check_status"
        | "aibom_sync_schedule"
        | "aibom_sync_summary"
        | "aibom_guard_events_backoff_active"
        | "aibom_user_inventory_recency"
        | "aibom_inventory_context"
        | "workspace_assessment_delivery"
        | "cached_policy_bundle"
        | "has_exact_cloud_review_receipt"
        | "count_guard_events_v1"
        | "get_request_resume"
        | "get_latest_request_resume"
        | "list_guard_operation_items"
        | "get_guard_client_attachment"
        | "list_guard_client_attachments"
        | "has_guard_surface_open"
        | "get_artifact_snapshot"
        | "list_artifact_snapshots"
        | "list_artifact_inventory"
        | "find_artifact_inventory_item"
        | "get_artifact_capability"
        | "list_receipts"
        | "observed_mcp_discovery"
        | "list_receipts_since_rowid"
        | "latest_receipt_rowid"
        | "get_receipt"
        | "get_receipt_for_approval_request"
        | "get_latest_receipt"
        | "receipt_decision_counts"
        | "run_storage_housekeeping"
        | "count_receipts"
        | "artifact_latest_diff"
        | "catalog_recorded_writer_version"
        | "cloud_workspace_id"
        | "oauth_sources_list"
        | "hook_approval_center_origin"
        | "workspace_assessment_watched_roots"
        | "is_manual_workspace_assessment_admission"
        | "workspace_assessment_worktree_root"
        | "list_workspace_fix_proposals"
        | "get_workspace_fix_proposal"
        | "list_workspace_fix_proposals_to_verify"
        | "list_workspace_assessment_worktrees"
        | "read_workspace_assessment_codebase_report"
        | "list_workspace_assessment_runs"
        | "latest_workspace_assessment_run"
        | "list_latest_assessed_workspace_runs"
        | crate::guard_store_state_ops::assessment_summary::METHOD
        | "workspace_assessment_feed_digest"
        | "get_runtime_state"
        | "read_local_cli_grant"
        | "read_local_cli_command_catalog"
        | "read_local_cli_command_states"
        | "list_local_cli_items"
        | "read_local_cli_revision"
        | "read_local_cli_surface"
        | "has_local_cli_block_rules"
        | "read_local_cli_capabilities"
        | "list_cached_advisories"
        | "read_cached_advisory_cli_page_v4"
        | "policy_source_contexts"
        | "matching_native_review_block"
        | "native_admitted_call" => Kind::Read,
        // Its lookup runs on the shared connection and its claim takes the
        // write lock itself, so no transaction is held around them.
        "settle_claimed_native_allow" => Kind::Read,
        crate::guard_store_egress_session::METHOD => Kind::Read,
        crate::guard_store_effect_ops::ANSWER_METHOD => Kind::Read,
        crate::guard_store_mission_grants::ISSUE_METHOD
        | crate::guard_store_mission_grants::REVOKE_METHOD
        | crate::guard_store_mission_grants::LIST_METHOD => Kind::Read,
        crate::guard_store_mission_grants::CHALLENGE_METHOD => Kind::Write,
        crate::guard_store_effect_ops::LIST_METHOD
        | crate::guard_store_effect_ops::DECISIONS_METHOD
        | crate::guard_store_presence_ops::DEVICES_METHOD
        | crate::guard_store_presence_ops::ENROLL_METHOD => Kind::Read,
        crate::guard_store_effect_ops::REMOVE_METHOD
        | crate::guard_store_effect_presence::CHALLENGE_METHOD
        | crate::guard_store_presence_ops::ENROLL_CHALLENGE_METHOD
        | crate::guard_store_presence_ops::REVOKE_METHOD => Kind::Write,
        // The same, followed by an approve-once spend that takes the write
        // lock itself once the claim has committed.
        "settle_claimed_native_review"
        | "select_claimed_native_review"
        | "finish_claimed_native_review" => Kind::Read,
        // Its exact Cloud read takes its own snapshot and its lookup opens its
        // own connection, so no transaction is held around them.
        "codex_live_allow_authority" | "prepare_codex_live_decision" => Kind::Read,
        // Its authority lookup opens its own connection, so it takes the
        // write lock itself only to record the continuation. That commit is
        // its own, so the call reports no committed write: no caller retries
        // it, and the outbox generation still follows its changes.
        "complete_codex_live_decision" | "complete_codex_live_review" | "record_codex_live_completion" => {
            Kind::Read
        }
        "list_command_activity_page"
        | "command_activity_analytics"
        | "get_command_activity_persistence_health"
        | "list_table_names"
        | "count_command_activities"
        | "list_command_activity_invalidations"
        | "command_activity_diagnostics"
        | "list_evidence"
        | "count_evidence"
        | "list_command_shadow_observations"
        | "observed_mcp_tool_actions"
        | "read_mcp_provider_choices"
        | "read_mcp_provider_authority_hash"
        | "read_local_mcp_provider_actions"
        | "read_local_mcp_workflows"
        | "read_local_mcp_skills"
        | "workflow_capability_plan"
        | "get_approval_request"
        | "get_launch_approval_rows"
        | "get_raw_approval_request_snapshot"
        | "list_approval_requests"
        | "list_approval_request_page"
        | "count_approval_requests"
        | "get_next_pending_request"
        | "get_approval_extension_allow_hint"
        | "pending_connector_group_rows"
        | "command_pack_baseline_retained"
        | "read_command_pack_activation"
        | "extension_control_schema_state"
        | "extension_control_snapshot_layers"
        | "list_command_pack_pending_records"
        | "command_pack_legacy_evidence_rows"
        | "command_pack_legacy_history_page"
        | "extension_control_snapshot_head"
        | "extension_control_recovery_transition"
        | "extension_control_transition_committed"
        | "connector_setup_advice"
        | "approval_desktop_notified_at"
        | "oldest_approval_request_created_at"
        | "cached_supply_chain_bundle"
        | "get_cached_supply_chain_bundle"
        | "newest_supply_chain_bundle_workspace"
        | "hook_managed_install_admission"
        // Only a digest, or the shape, of the stored sign-in record leaves
        // the store.
        | "oauth_sign_in_stamp"
        | "oauth_sign_in_presence"
        // The bundle and every row it is judged against, as one view.
        | "policy_bundle_trust_rows"
        | "policy_bundle_trust_rows_paged"
        | "policy_bundle_trust_page"
        // The Guard Cloud status rows, read as one view.
        | "cloud_status_rows"
        // Fleet opt-out, inventory request and accepted status, read as one view.
        | "fleet_inventory_prepare_v3"
        | "fleet_posture_state"
        // Local CLI status combines fleet and cloud rows under one snapshot.
        | crate::guard_store_sync_state::fleet_posture_state::CLI_STATUS_METHOD
        // Several named rows a caller combines, read as one view.
        | "sync_payload_snapshot"
        // Every named command queue lane, read as one view.
        | "command_queue_lane_rows"
        // Two rows read as one consent pair.
        | "exact_cloud_review_state"
        | "consumer_artifact_history"
        | "workspace_fix_verification_pending" => Kind::Snapshot,
        // The authority revision and the two continuity rows a commit is
        // checked against, as one view.
        "custom_extension_continuity_rows" => Kind::Snapshot,
        // The memory policy version and rule registry a signed memory
        // bundle is checked and planned against, as one view.
        "review_policy_memory_rows" => Kind::Snapshot,
        // Admission evidence only: a deferred read that never finalizes the
        // outbox, so it cannot wait on the write lock.
        "read_legacy_codex_probe_receipt" => Kind::Snapshot,
        // The hook table and then the prompt table, read from one view.
        "get_native_decision_receipt" | "read_validated_native_decision_receipt" => Kind::Snapshot,
        // One consistent view of the request and the allow issued for it.
        "peek_waited_exact_cloud_package_allow" => Kind::Snapshot,
        "consume_waited_exact_cloud_package_allow" => Kind::Write,
        "workflow_capability_commit" => Kind::Write,
        // The native schema chain (BP-T040): every step in one write
        // transaction, so a failed check leaves the store as it was.
        "ensure_native_schema" => Kind::Write,
        "consume_native_review_approval"
        | "settle_native_review_reuse"
        | crate::hook_review_reuse_completion::METHOD
        | crate::hook_review_reuse_completion::SELECTION_METHOD
        | "spend_native_review_live_resume"
        | crate::native_admitted_call::RECORD_METHOD
        | crate::native_admitted_call::REVIEW_METHOD
        | "resolve_matching_approval_requests"
        | "resolve_approval_request"
        | "resolve_one_request_only"
        | "resolve_harness_native_approval_request"
        | "apply_temporary_mcp_grant_resolution"
        | "apply_signed_remote_exact_result"
        | "record_local_once_approval"
        | "resolve_request_with_queue_result"
        | "resolve_native_workspace_review_request"
        | "resolve_matching_duplicate_requests"
        | "mark_approval_desktop_notified"
        | "add_approval_request"
        | "propose_contained_roots"
        | "queue_blocked_approvals"
        | "add_native_review_approval_request"
        | "add_silent_native_review_approval_request"
        | "add_claude_native_review_approval_request"
        | "add_claude_approval_request"
        | crate::hook_review_pause_effect_op::METHOD
        | "refresh_review_event_outbox_binding_for_identity"
        | "refresh_review_event_outbox_binding"
        | "reassign_quarantined_review_events"
        | "acknowledge_review_events"
        | "retry_review_events"
        | "quarantine_review_event"
        | "requeue_pending_review_events"
        | "requeue_pending_review_events_with_marker"
        | "receipt_redaction_bookkeeping"
        | "record_policy_bundle_activation"
        | "record_policy_bundle_rejection"
        | "record_sync_summary"
        | "repair_rejected_review_correlation"
        | "recover_review_snapshot_sequences"
        | "settle_rejected_review_events"
        | "forget_review_rejection_counts"
        | "record_command_activity"
        | "probe_command_activity_persistence"
        | "probe_command_activity_repair"
        | "transition_command_activity"
        | "record_command_activity_persistence_failure"
        | "record_command_activity_observation_conflict"
        | "maintain_command_activity"
        | "rebuild_command_activity_rollups"
        | "record_command_activity_feedback"
        | "clear_command_activity_evidence"
        | "add_evidence"
        | "clear_evidence"
        | "upsert_guard_session"
        | "upsert_guard_operation"
        | "get_mcp_policy_request"
        | "link_codex_live_wait"
        | "add_guard_operation_item"
        | "attach_guard_client"
        | "renew_guard_client_attachment"
        | "record_guard_surface_open"
        | "save_artifact_snapshot"
        | "delete_artifact_snapshot"
        | "record_artifact_diff"
        | "record_inventory_artifact"
        | "record_consumer_artifact_persistence"
        | "mark_inventory_removed"
        | "save_artifact_capability"
        | "upsert_provenance_cache"
        | "next_aibom_trust_attestation_sequence"
        | "add_receipt"
        | "record_headless_receipt"
        | "record_tool_call_evidence"
        | "record_native_decision_receipt"
        | "set_receipt_action_envelope"
        | "update_receipt_policy_decision"
        | "update_receipt_approval_context"
        | "amend_receipt_authority_evidence"
        | "list_receipts_for_command_detail_backfill"
        | "receipt_summary_between"
        | "receipt_analytics"
        | "reconcile_receipt_events"
        | "mark_requests_read"
        | "clear_approval_requests"
        | "mark_request_unread"
        | "clear_read_state"
        | "set_device_label"
        | "set_sync_payload"
        | "write_credential_sync_payload"
        | "insert_sync_payload_if_absent"
        | "delete_sync_payload"
        | "delete_sync_payloads"
        | "record_command_queue_lease_limit"
        | "transition_command_queue_state"
        | "transition_cloud_review_sync_state"
        | "record_cloud_review_recovery"
        | "queue_approval_attention"
        | "take_approval_attention"
        | "request_worker_refresh"
        | "take_worker_refresh_request"
        | "record_worker_refresh_status"
        | "record_aibom_sync_summary"
        | "record_aibom_guard_events_unavailable"
        | "record_aibom_user_inventory"
        | "record_aibom_inventory_context"
        | "record_review_verification_keyring"
        | "record_aibom_inventory_daemon"
        | "record_repair_self_check"
        | "commit_workspace_assessment_sent"
        | "settle_workspace_fix_proposals"
        | "verify_workspace_fix_proposals"
        | "store_prepared_workspace_fix_proposals"
        | "set_workspace_fix_proposal_state"
        | "record_policy_bundle_failure_ack"
        | "replace_exact_cloud_review_state"
        | "transition_native_workspace_review_replay_marker"
        | "record_native_workspace_review_replay_scan"
        | "record_workspace_review_enrollment"
        | "set_fleet_posture_reporting"
        | "request_full_fleet_inventory"
        | "commit_fleet_posture_sent"
        | "record_fleet_posture_diagnostics"
        | "record_fleet_posture_runtimes"
        | "fleet_posture_hash_key"
        | "rotate_installation_id"
        | "add_event"
        | "set_managed_install"
        | "bump_managed_install_revision"
        | "add_guard_event_v1"
        | "cache_supply_chain_bundle"
        | "list_guard_events_v1"
        | "mark_guard_events_v1_uploaded"
        | "maintain_storage"
        | "managed_keyring_reconcile"
        | "upsert_runtime_state"
        | "repair_daemon_registration"
        | "set_workspace_assessment_paused"
        | "enqueue_workspace_assessment"
        | "claim_workspace_assessment"
        | "finish_workspace_assessment"
        | "renew_workspace_assessment_lease"
        | "cancel_workspace_assessment"
        | "record_workspace_assessment_observation"
        | "observe_workspace_assessment"
        | "admit_workspace_assessment"
        | "end_unregistered_workspace_assessment_admissions"
        | "clear_runtime_state"
        | "record_local_cli_observation"
        | "replace_local_cli_commands"
        | "apply_custom_extension_continuity"
        | "upsert_local_cli_grant"
        | "merge_local_cli_commands"
        | "forget_local_cli_observation"
        | "note_local_cli_capability_cause"
        | "record_connector_setup_context"
        | "local_cli_replay_allowed"
        | "prune_inactive_local_cli_observations"
        | "cache_advisories"
        | "upsert_policy"
        | "clear_policy_decisions"
        | "import_policy_rows"
        | "apply_mcp_policy_request"
        | "stage_mcp_policy_request"
        | "expire_mcp_policy_request"
        | "decline_mcp_policy_request"
        | "fail_mcp_policy_request" => Kind::Write,
        "list_pending_mcp_policy_requests" | "policy_rows_fingerprint" => Kind::Snapshot,
        "policy_row_presence"
        | "extension_control_authority_head"
        | "policy_claim_bundle_binding"
        | crate::guard_store_local_cli_history_replay::METHOD => Kind::Snapshot,
        crate::guard_store_policy_projection::PLAN_METHOD
        | crate::guard_store_policy_projection::PROJECT_METHOD => Kind::Snapshot,
        "find_local_mcp_observation" => Kind::Read,
        "ensure_local_mcp_observation"
        | "reconcile_remote_mcp_declarations"
        | "record_composio_discovery" => Kind::Write,
        _ if connect::is_state_read(method) => Kind::Read,
        _ if connect::handles(method) => Kind::Write,
        _ => return None,
    })
}
