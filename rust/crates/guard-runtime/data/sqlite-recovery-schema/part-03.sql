CREATE TABLE mcp_policy_requests (
    request_id text primary key,
    idempotency_key_hash text not null unique,
    status text not null default 'pending',
    policy_document_id text not null,
    policy_document_digest text not null,
    expected_current_digest text,
    expected_policy_generation integer,
    mode text not null,
    canonical_policy_yaml text not null,
    plan_json text not null,
    created_at text not null,
    expires_at text not null,
    resolved_at text,
    result_json text,
    failure_code text
);
CREATE TABLE guard_review_outbox_events (
          stream_sequence integer primary key autoincrement,
          event_id text not null unique,
          local_request_id text not null,
          request_sequence integer not null,
          event_type text not null,
          event_schema_version integer not null,
          payload_json text not null,
          payload_hash text not null,
          occurred_at text not null,
          oauth_source text,
          oauth_subject_hash text,
          workspace_id text,
          machine_id text,
          machine_installation_id text,
          binding_status text not null check(binding_status in ('ready', 'quarantined')),
          quarantine_reason text,
          acknowledged_at text,
          attempt_count integer not null default 0,
          next_attempt_at text,
          last_error text,
          unique(local_request_id, request_sequence)
        );
CREATE TABLE guard_review_outbox_cursors (
          oauth_source text not null,
          oauth_subject_hash text not null,
          workspace_id text not null,
          machine_id text not null,
          machine_installation_id text not null,
          acknowledged_stream_sequence integer not null default 0,
          updated_at text not null,
          primary key (
            oauth_source, oauth_subject_hash, workspace_id,
            machine_id, machine_installation_id
          )
        );
CREATE TABLE guard_review_outbox_request_sequences (
          local_request_id text primary key,
          last_sequence integer not null check(last_sequence > 0),
          updated_at text not null,
          oauth_source text,
          oauth_subject_hash text,
          workspace_id text,
          machine_id text,
          machine_installation_id text
        );
CREATE TABLE guard_review_outbox_wake_state (
          singleton integer primary key check(singleton = 1),
          generation integer not null
        );
CREATE TABLE receipt_aggregate_totals (
          totals_key text primary key,
          total integer not null default 0,
          allowed integer not null default 0,
          blocked integer not null default 0,
          reviewed integer not null default 0,
          first_activity_at text,
          last_activity_at text
        );
CREATE TABLE receipt_daily_rollups (
          day_key text primary key,
          total integer not null default 0,
          allowed integer not null default 0,
          blocked integer not null default 0,
          reviewed integer not null default 0
        );
CREATE TABLE receipt_harness_rollups (
          harness text primary key,
          total integer not null default 0,
          allowed integer not null default 0,
          blocked integer not null default 0,
          reviewed integer not null default 0
        );
CREATE TABLE receipt_artifact_rollups (
          artifact_key text primary key,
          total integer not null default 0,
          allowed integer not null default 0,
          blocked integer not null default 0,
          reviewed integer not null default 0
        );
CREATE TABLE receipt_rollup_actions (
          receipt_id text primary key references runtime_receipts(receipt_id) on delete cascade,
          policy_decision text not null,
          dirty integer not null default 0 check (dirty in (0, 1))
        );
CREATE TABLE guard_storage_maintenance (
          singleton integer primary key check (singleton = 1),
          archived_receipts integer not null default 0,
          last_run_at text,
          last_receipts_archived integer not null default 0,
          last_guard_events_deleted integer not null default 0,
          last_cloud_events_deleted integer not null default 0,
          last_pages_reclaimed integer not null default 0
        );
insert into "sync_state" values ('guard_review_outbox_events_migrated', '{"migrated":true}', strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "sync_state" values ('receipt_rollups_rebuild_pending', '{}', strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "guard_devices" values ('local-device', lower(hex(randomblob(6)) || '4' || substr(hex(randomblob(2)), 2) || substr('89ab', (random() & 3) + 1, 1) || substr(hex(randomblob(8)), 2)), 'Local machine', strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'), strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (2, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (3, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (4, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (5, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (6, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (7, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (8, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (9, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (10, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (11, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (12, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (13, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (14, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (15, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (16, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (17, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (18, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (19, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (20, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (21, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (22, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (23, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (25, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (26, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (27, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (28, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (29, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (30, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (31, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (32, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (33, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (34, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (35, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "schema_migrations" values (36, strftime('%Y-%m-%dT%H:%M:%f+00:00', 'now'));
insert into "guard_approval_authority_revision" values (1, 0);
insert into "command_activity_health" values (1, 0, 0, NULL, NULL, '1.0.0');
insert into "command_activity_health_active" values (1, 0, 0, 0);
insert into "command_activity_maintenance" values (1, NULL, NULL, NULL, NULL, NULL, 0, 0, 0, 0, 0, 'guard.command-activity-maintenance.v1');
insert into "extension_control_schema_migration" values (1, 4, '2c794fd6a481b7bb52eba1f104328d0e5990f9fc52ffd3b46d9d7c262a1ee226');
insert into "extension_control_authority_epoch" values (1, 0);
insert into "local_cli_schema_migration" values (1, 14, '0027071f481228a23c973fce376729e61d005ebd593b20d81101323c5a197f76');
insert into "local_cli_authority" values (1, 0);
insert into "guard_review_outbox_wake_state" values (1, 0);
insert into "guard_storage_maintenance" values (1, 0, NULL, 0, 0, 0, 0);
CREATE INDEX idx_guard_events_recent
            on guard_events (occurred_at desc, event_id desc)
            ;
CREATE INDEX idx_guard_events_name_recent
            on guard_events (event_name, occurred_at desc, event_id desc)
            ;
CREATE INDEX idx_guard_local_once_approvals_lookup
            on guard_local_once_approvals (claimed_at, harness, artifact_id, artifact_hash, expires_at)
            ;
CREATE INDEX idx_guard_local_once_reuse_artifact
            on guard_local_once_approvals (action, harness, artifact_id, created_at desc, approval_id desc)
            ;
CREATE INDEX idx_guard_local_once_reuse_hash
            on guard_local_once_approvals (action, harness, artifact_hash, created_at desc, approval_id desc)
            ;
CREATE INDEX idx_guard_local_once_diagnostic_artifact
            on guard_local_once_approvals (harness, artifact_id, created_at desc, approval_id desc)
            where claimed_at is null and action = 'allow'
            ;
CREATE INDEX idx_guard_local_once_diagnostic_hash
            on guard_local_once_approvals (harness, artifact_hash, created_at desc, approval_id desc)
            where claimed_at is null and action = 'allow'
            ;
CREATE TRIGGER trg_policy_decisions_authority_insert
            after insert on policy_decisions begin
              update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
            end;
CREATE TRIGGER trg_policy_decisions_authority_update
            after update on policy_decisions begin
              update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
            end;
CREATE TRIGGER trg_policy_decisions_authority_delete
            after delete on policy_decisions begin
              update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
            end;
CREATE TRIGGER trg_local_once_authority_insert
            after insert on guard_local_once_approvals begin
              update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
            end;
CREATE TRIGGER trg_local_once_authority_update
            after update on guard_local_once_approvals begin
              update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
            end;
CREATE TRIGGER trg_local_once_authority_delete
            after delete on guard_local_once_approvals begin
              update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
            end;
CREATE INDEX idx_guard_cloud_events_sync
            on guard_cloud_events (uploaded_at, occurred_at)
            ;
CREATE INDEX idx_scanner_cache_key
            on scanner_cache (cache_key)
            ;
CREATE INDEX idx_guard_request_read_state_read_at
            on guard_request_read_state (read_at desc)
            ;
CREATE INDEX idx_native_hook_decision_receipts_recorded_at
        on native_hook_decision_receipts (recorded_at)
        ;
CREATE INDEX idx_native_prompt_decision_receipts_recorded_at
        on native_prompt_decision_receipts (recorded_at)
        ;
CREATE INDEX idx_command_activity_occurred_at
        on command_activity (occurred_at desc, activity_id desc)
        ;
CREATE INDEX idx_command_activity_harness_occurred_at
        on command_activity (harness, occurred_at desc, activity_id desc)
        ;
CREATE INDEX idx_command_activity_match_rule
        on command_activity_matches (rule_id, activity_id)
        ;
CREATE INDEX idx_command_activity_match_extension
        on command_activity_matches (extension_id, activity_id)
        ;
CREATE INDEX idx_command_activity_correlation_lookup
        on command_activity_correlations (kind, harness, key_id, digest)
        ;
CREATE UNIQUE INDEX idx_command_activity_request_correlation_unique
        on command_activity_correlations (harness, key_id, digest)
        where kind = 'request'
        ;
CREATE TRIGGER trg_command_activity_matches_parent
        before insert on command_activity_matches
        when not exists (
          select 1 from command_activity where activity_id = new.activity_id
        )
        begin
          select raise(abort, 'command activity match requires parent activity');
        end;
CREATE TRIGGER trg_command_activity_effects_parent
        before insert on command_activity_match_effects
        when not exists (
          select 1 from command_activity_matches
          where activity_id = new.activity_id and ordinal = new.ordinal
        )
        begin
          select raise(abort, 'command activity effect requires parent match');
        end;
CREATE TRIGGER trg_command_activity_correlations_parent
        before insert on command_activity_correlations
        when not exists (
          select 1 from command_activity where activity_id = new.activity_id
        )
        begin
          select raise(abort, 'command activity correlation requires parent activity');
        end;
CREATE TRIGGER trg_command_activity_delete_children
        after delete on command_activity
        begin
          delete from command_activity_correlations where activity_id = old.activity_id;
          delete from command_activity_matches where activity_id = old.activity_id;
        end;
CREATE TRIGGER trg_command_activity_match_delete_effects
        after delete on command_activity_matches
        begin
          delete from command_activity_match_effects
          where activity_id = old.activity_id and ordinal = old.ordinal;
        end;
CREATE TRIGGER trg_command_activity_id_immutable
        before update of activity_id on command_activity
        when new.activity_id != old.activity_id
        begin
          select raise(abort, 'command activity identity is immutable');
        end;
CREATE TRIGGER trg_command_activity_match_parent_immutable
        before update of activity_id, ordinal on command_activity_matches
        when new.activity_id != old.activity_id or new.ordinal != old.ordinal
        begin
          select raise(abort, 'command activity match parent is immutable');
        end;
CREATE TRIGGER trg_command_activity_effect_parent_immutable
        before update of activity_id, ordinal on command_activity_match_effects
        when new.activity_id != old.activity_id or new.ordinal != old.ordinal
        begin
          select raise(abort, 'command activity effect parent is immutable');
        end;
CREATE TRIGGER trg_command_activity_correlation_parent_immutable
        before update of activity_id on command_activity_correlations
        when new.activity_id != old.activity_id
        begin
          select raise(abort, 'command activity correlation parent is immutable');
        end;
CREATE INDEX idx_command_activity_rollup_membership_day
        on command_activity_rollup_membership (detail_present, day, activity_id)
        ;
CREATE INDEX idx_command_activity_rollup_membership_occurred_at
        on command_activity_rollup_membership (detail_present, occurred_at, activity_id)
        ;
CREATE TRIGGER trg_command_activity_rollup_membership_parent
        before insert on command_activity_rollup_membership
        when not exists (
          select 1 from command_activity where activity_id = new.activity_id
        )
        begin
          select raise(abort, 'command activity rollup membership parent is missing');
        end;
CREATE TRIGGER trg_command_activity_rollup_membership_detail_deleted
        after delete on command_activity
        begin
          update command_activity_rollup_membership
          set detail_present = 0 where activity_id = old.activity_id;
        end;
CREATE TRIGGER trg_command_activity_rollup_pending_parent_inserted
        after insert on command_activity
        begin
          insert or ignore into command_activity_rollup_pending (activity_id, occurred_at)
          values (new.activity_id, new.occurred_at);
        end;
CREATE TRIGGER trg_command_activity_rollup_pending_membership_inserted
        after insert on command_activity_rollup_membership
        begin
          delete from command_activity_rollup_pending where activity_id = new.activity_id;
        end;
CREATE TRIGGER trg_command_activity_rollup_pending_parent_deleted
        after delete on command_activity
        begin
          delete from command_activity_rollup_pending where activity_id = old.activity_id;
        end;
CREATE INDEX idx_command_activity_feedback_label
        on command_activity_feedback (label, updated_at desc, activity_id desc)
        ;
CREATE INDEX idx_command_activity_execution_status_occurred_at
        on command_activity (execution_status, occurred_at desc, activity_id desc)
        ;
CREATE INDEX idx_command_activity_proof_level_occurred_at
        on command_activity (proof_level, occurred_at desc, activity_id desc)
        ;
CREATE INDEX idx_command_activity_approval_reuse_occurred_at
        on command_activity (approval_reuse_status, occurred_at desc, activity_id desc)
        ;
CREATE INDEX idx_command_activity_prompted_occurred_at
        on command_activity (prompted, occurred_at desc, activity_id desc)
        ;
CREATE TRIGGER trg_command_activity_invalidation_insert
        after insert on command_activity
        begin
          insert into command_activity_invalidations (activity_id) values (new.activity_id);
          delete from command_activity_invalidations
          where sequence <= last_insert_rowid() - 10000;
        end;
CREATE TRIGGER trg_command_activity_invalidation_update
        after update on command_activity
        begin
          insert into command_activity_invalidations (activity_id) values (new.activity_id);
          delete from command_activity_invalidations
          where sequence <= last_insert_rowid() - 10000;
        end;
CREATE TRIGGER trg_command_activity_invalidation_delete
        after delete on command_activity
        begin
          insert into command_activity_invalidations (activity_id) values (old.activity_id);
          delete from command_activity_invalidations
          where sequence <= last_insert_rowid() - 10000;
        end;
CREATE TRIGGER trg_command_activity_feedback_invalidation_insert
        after insert on command_activity_feedback
        begin
          insert into command_activity_invalidations (activity_id) values (new.activity_id);
          delete from command_activity_invalidations
          where sequence <= last_insert_rowid() - 10000;
        end;
CREATE TRIGGER trg_command_activity_feedback_invalidation_update
        after update on command_activity_feedback
        begin
          insert into command_activity_invalidations (activity_id) values (new.activity_id);
          delete from command_activity_invalidations
          where sequence <= last_insert_rowid() - 10000;
        end;
CREATE TRIGGER trg_command_activity_feedback_invalidation_delete
        after delete on command_activity_feedback
        begin
          insert into command_activity_invalidations (activity_id) values (old.activity_id);
          delete from command_activity_invalidations
          where sequence <= last_insert_rowid() - 10000;
        end;
CREATE TRIGGER trg_command_activity_invocation_immutable
        before update on command_activity_invocation
        begin
          select raise(abort, 'command_activity_invocation_immutable');
        end;
CREATE TRIGGER trg_command_activity_invocation_parent
        before insert on command_activity_invocation
        when not exists (
          select 1 from command_activity where activity_id = new.activity_id
        )
        begin
          select raise(abort, 'command activity invocation parent is missing');
        end;
CREATE INDEX idx_evidence_created on guard_evidence(created_at desc);
CREATE INDEX idx_evidence_action on guard_evidence(action_id);
CREATE INDEX idx_evidence_harness_workspace on guard_evidence(harness, workspace);
CREATE INDEX idx_evidence_request_created on guard_evidence(request_id, created_at desc);
CREATE INDEX idx_evidence_identity_created on guard_evidence(action_identity, created_at desc);
CREATE INDEX idx_evidence_harness_created on guard_evidence(harness, created_at desc);
CREATE INDEX idx_evidence_category_severity_created on guard_evidence(category, severity, created_at desc);
CREATE INDEX idx_evidence_harness_category_severity_created on guard_evidence(harness, category, severity, created_at desc);
CREATE TRIGGER trg_extension_control_epoch_extension_control_schema_migration_insert after insert on extension_control_schema_migration begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_schema_migration_update after update on extension_control_schema_migration begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_schema_migration_delete after delete on extension_control_schema_migration begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_snapshot_insert after insert on extension_control_authority_snapshot begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_snapshot_update after update on extension_control_authority_snapshot begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_snapshot_delete after delete on extension_control_authority_snapshot begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_catalog_manifest_insert after insert on extension_control_catalog_manifest begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_catalog_manifest_update after update on extension_control_catalog_manifest begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_catalog_manifest_delete after delete on extension_control_catalog_manifest begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_transition_insert after insert on extension_control_authority_transition begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_transition_update after update on extension_control_authority_transition begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_transition_delete after delete on extension_control_authority_transition begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_proof_insert after insert on extension_control_authority_proof begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_proof_update after update on extension_control_authority_proof begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_extension_control_authority_proof_delete after delete on extension_control_authority_proof begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_guard_events_insert after insert on guard_events when new.event_name = 'extension_control_authority_catalog_migrated' begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_guard_events_update after update on guard_events when (old.event_name = 'extension_control_authority_catalog_migrated') or (new.event_name = 'extension_control_authority_catalog_migrated') begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_guard_events_delete after delete on guard_events when old.event_name = 'extension_control_authority_catalog_migrated' begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_sync_state_insert after insert on sync_state when new.state_key in ('managed_controls_active', 'managed_controls_revision') begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_sync_state_update after update on sync_state when (old.state_key in ('managed_controls_active', 'managed_controls_revision')) or (new.state_key in ('managed_controls_active', 'managed_controls_revision')) begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER trg_extension_control_epoch_sync_state_delete after delete on sync_state when old.state_key in ('managed_controls_active', 'managed_controls_revision') begin update extension_control_authority_epoch set epoch = epoch + 1 where singleton = 1; end;
CREATE TRIGGER workspace_assessment_generation_monotonic
    BEFORE UPDATE OF dirty_generation, last_completed_generation ON workspace_assessment_state
    WHEN NEW.dirty_generation < OLD.dirty_generation
        OR NEW.last_completed_generation < OLD.last_completed_generation
    BEGIN SELECT RAISE(ABORT, 'assessment generations cannot move backward'); END;
CREATE UNIQUE INDEX workspace_assessment_one_active
    ON workspace_assessment_runs (codebase_key, worktree_key) WHERE state = 'running'
    ;
CREATE UNIQUE INDEX workspace_assessment_one_queued
    ON workspace_assessment_runs (codebase_key, worktree_key) WHERE state = 'queued'
    ;
CREATE INDEX workspace_assessment_recent
    ON workspace_assessment_runs (codebase_key, worktree_key, created_at_ms DESC)
    ;
CREATE INDEX workspace_fix_proposals_recent
    ON workspace_fix_proposals (codebase_key, worktree_key, created_at_ms DESC)
    ;
CREATE INDEX idx_guard_workflow_capability_expiry
    on guard_workflow_capabilities (revoked_at, expires_at, capability_id);
CREATE INDEX idx_guard_workflow_receipt_capability
    on guard_workflow_capability_receipts (capability_id, use_number);
CREATE INDEX idx_guard_workflow_receipt_event
    on guard_workflow_capability_receipts (event_id);
CREATE TRIGGER trg_guard_workflow_capability_claim_immutable
    before update of capability_id, approval_provenance_id, nonce, signed_claim_json, key_id,
      issued_at, not_before, expires_at, max_uses on guard_workflow_capabilities
    begin select raise(abort, 'workflow_capability_claim_immutable'); end;
CREATE TRIGGER trg_guard_workflow_capability_no_delete
    before delete on guard_workflow_capabilities
    begin select raise(abort, 'workflow_capability_delete_forbidden'); end;
CREATE TRIGGER trg_guard_workflow_receipt_immutable_update
    before update on guard_workflow_capability_receipts
    begin select raise(abort, 'workflow_capability_receipt_immutable'); end;
CREATE TRIGGER trg_guard_workflow_receipt_immutable_delete
    before delete on guard_workflow_capability_receipts
    begin select raise(abort, 'workflow_capability_receipt_delete_forbidden'); end;
CREATE TRIGGER trg_guard_workflow_receipt_require_parents
    before insert on guard_workflow_capability_receipts
    begin
      select case when not exists (
        select 1 from guard_workflow_capabilities where capability_id = new.capability_id
      ) then raise(abort, 'workflow_capability_parent_missing') end;
      select case when not exists (
        select 1 from guard_events where event_id = new.event_id
      ) then raise(abort, 'workflow_capability_event_missing') end;
    end;
CREATE TRIGGER trg_guard_workflow_event_preserve_link
    before delete on guard_events when exists (
      select 1 from guard_workflow_capability_receipts where event_id = old.event_id
      union all
      select 1 from guard_workflow_capability_authority_transitions where event_id = old.event_id
    ) begin select raise(abort, 'workflow_capability_event_referenced'); end;
CREATE TRIGGER trg_guard_workflow_authority_state_no_delete
    before delete on guard_workflow_capability_authority_state
    begin select raise(abort, 'workflow_capability_authority_state_delete_forbidden'); end;
CREATE TRIGGER trg_guard_workflow_revocation_immutable_update
    before update on guard_workflow_capability_revocations
    begin select raise(abort, 'workflow_capability_revocation_immutable'); end;
CREATE TRIGGER trg_guard_workflow_revocation_immutable_delete
    before delete on guard_workflow_capability_revocations
    begin select raise(abort, 'workflow_capability_revocation_delete_forbidden'); end;
CREATE TRIGGER trg_guard_workflow_revocation_require_parent
    before insert on guard_workflow_capability_revocations when not exists (
      select 1 from guard_workflow_capabilities where capability_id = new.capability_id
    ) begin select raise(abort, 'workflow_capability_revocation_parent_missing'); end;
