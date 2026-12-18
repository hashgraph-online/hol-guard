CREATE TRIGGER trg_guard_workflow_transition_immutable_update
    before update on guard_workflow_capability_authority_transitions
    begin select raise(abort, 'workflow_capability_transition_immutable'); end;
CREATE TRIGGER trg_guard_workflow_transition_immutable_delete
    before delete on guard_workflow_capability_authority_transitions
    begin select raise(abort, 'workflow_capability_transition_delete_forbidden'); end;
CREATE TRIGGER trg_guard_workflow_transition_require_parents
    before insert on guard_workflow_capability_authority_transitions
    begin
      select case when not exists (
        select 1 from guard_workflow_capabilities where capability_id = new.capability_id
      ) then raise(abort, 'workflow_capability_transition_parent_missing') end;
      select case when new.event_id is not null and not exists (
        select 1 from guard_events where event_id = new.event_id
      ) then raise(abort, 'workflow_capability_transition_event_missing') end;
    end;
CREATE INDEX idx_command_activity_shadow_comparison
    on command_activity_shadow_evaluations (comparison, occurred_at desc, activity_id desc);
CREATE INDEX idx_command_activity_shadow_cohort
    on command_activity_shadow_cohorts (cohort, activity_id);
CREATE TRIGGER trg_command_activity_shadow_evaluations_immutable
    before update on command_activity_shadow_evaluations
    begin select raise(abort, 'command_activity_shadow_evaluations_immutable'); end;
CREATE TRIGGER trg_command_activity_shadow_cohorts_immutable
    before update on command_activity_shadow_cohorts
    begin select raise(abort, 'command_activity_shadow_cohorts_immutable'); end;
CREATE TRIGGER trg_command_activity_shadow_require_activity
    before insert on command_activity_shadow_evaluations
    begin
      select case when not exists (
        select 1 from command_activity
        where activity_id = new.activity_id and occurred_at = new.occurred_at
      ) then raise(abort, 'command_activity_shadow_activity_missing') end;
    end;
CREATE TRIGGER trg_command_activity_shadow_require_evaluation
    before insert on command_activity_shadow_cohorts
    begin
      select case when not exists (
        select 1 from command_activity_shadow_evaluations where activity_id = new.activity_id
      ) then raise(abort, 'command_activity_shadow_evaluation_missing') end;
      select case when new.ordinal != (
        select count(*) from command_activity_shadow_cohorts where activity_id = new.activity_id
      ) then raise(abort, 'command_activity_shadow_cohort_ordinal_invalid') end;
    end;
CREATE TRIGGER trg_command_activity_shadow_require_comparison
    before insert on command_activity_shadow_evaluations
    begin
      select case when new.comparison != case
        when (
          case new.proposed_action
            when 'allow' then 0 when 'warn' then 1 when 'review' then 2
            when 'require-reapproval' then 3 when 'sandbox-required' then 4 else 5 end
        ) < (
          case new.current_action
            when 'allow' then 0 when 'warn' then 1 when 'review' then 2
            when 'require-reapproval' then 3 when 'sandbox-required' then 4 else 5 end
        ) then 'lowered'
        when new.proposed_action = new.current_action then 'unchanged'
        else 'strengthened'
      end then raise(abort, 'command_activity_shadow_comparison_invalid') end;
    end;
CREATE TRIGGER trg_command_activity_shadow_delete_cohorts
    after delete on command_activity_shadow_evaluations
    begin
      delete from command_activity_shadow_cohorts where activity_id = old.activity_id;
    end;
CREATE TRIGGER trg_command_activity_shadow_delete_evaluation
    after delete on command_activity
    begin
      delete from command_activity_shadow_evaluations where activity_id = old.activity_id;
    end;
CREATE INDEX idx_mcp_policy_requests_status on mcp_policy_requests (status);
CREATE INDEX idx_mcp_policy_requests_expires on mcp_policy_requests (expires_at);
CREATE INDEX idx_mcp_policy_requests_idempotency on mcp_policy_requests (idempotency_key_hash);
CREATE INDEX idx_supply_chain_bundle_cached_at ON guard_supply_chain_bundle_cache(cached_at);
CREATE INDEX idx_supply_chain_eval_bundle_version ON guard_supply_chain_eval_cache(bundle_version);
CREATE INDEX idx_supply_chain_eval_updated_at ON guard_supply_chain_eval_cache(updated_at);
CREATE INDEX idx_ti_bundle_version ON guard_threat_intel_bundles(version DESC);
CREATE INDEX idx_ti_bundle_expires ON guard_threat_intel_bundles(expires_at);
CREATE INDEX idx_ti_match_bundle ON guard_threat_intel_matches(bundle_id);
CREATE INDEX idx_ti_match_artifact ON guard_threat_intel_matches(artifact_id);
CREATE INDEX idx_ti_match_severity ON guard_threat_intel_matches(severity, matched_at DESC);
CREATE INDEX idx_policy_decisions_reuse_artifact
    on policy_decisions (action, harness, artifact_id, updated_at desc, decision_id desc)
    ;
CREATE INDEX idx_policy_decisions_reuse_hash
    on policy_decisions (action, harness, artifact_hash, updated_at desc, decision_id desc)
    ;
CREATE INDEX idx_policy_decisions_reuse_publisher
    on policy_decisions (action, harness, publisher, updated_at desc, decision_id desc)
    ;
CREATE INDEX idx_policy_decisions_lookup_artifact
    on policy_decisions (artifact_id, harness, artifact_hash, updated_at desc, decision_id desc)
    where scope = 'artifact'
    ;
CREATE INDEX idx_policy_decisions_lookup_workspace
    on policy_decisions (workspace, harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
    where scope = 'workspace'
    ;
CREATE INDEX idx_policy_decisions_lookup_publisher
    on policy_decisions (publisher, harness, artifact_hash, updated_at desc, decision_id desc)
    where scope = 'publisher'
    ;
CREATE INDEX idx_policy_decisions_lookup_publisher_legacy
    on policy_decisions (publisher, harness, artifact_hash, updated_at desc, decision_id desc)
    where scope = 'publisher' and artifact_hash is not null
      and artifact_hash not like 'guard-approval-context:v1:%'
    ;
CREATE INDEX idx_policy_decisions_lookup_harness
    on policy_decisions (harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
    where scope = 'harness'
    ;
CREATE INDEX idx_policy_decisions_lookup_harness_legacy
    on policy_decisions (harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
    where scope = 'harness' and artifact_hash is not null
      and artifact_hash not like 'guard-approval-context:v1:%'
    ;
CREATE INDEX idx_policy_decisions_lookup_global
    on policy_decisions (harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
    where scope = 'global'
    ;
CREATE INDEX idx_policy_decisions_lookup_global_legacy
    on policy_decisions (harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
    where scope = 'global' and artifact_hash is not null
      and artifact_hash not like 'guard-approval-context:v1:%'
    ;
CREATE INDEX idx_policy_decisions_diagnostic_harness_broad
    on policy_decisions (harness, updated_at desc, decision_id desc)
    where scope = 'harness' and action = 'allow' and artifact_id is null
    ;
CREATE INDEX idx_policy_decisions_diagnostic_global_broad
    on policy_decisions (harness, updated_at desc, decision_id desc)
    where scope = 'global' and action = 'allow' and artifact_id is null
    ;
CREATE INDEX idx_policy_decisions_diagnostic_publisher
    on policy_decisions (harness, publisher, updated_at desc, decision_id desc)
    where scope = 'publisher' and action = 'allow'
    ;
CREATE INDEX idx_guard_exact_cloud_local_once_lookup
                on guard_local_once_approvals (authority_kind, request_id, claimed_at, expires_at)
                ;
CREATE INDEX idx_approval_status_created on approval_requests(status, created_at desc);
CREATE INDEX idx_approval_status_harness_created on approval_requests(status, harness, created_at desc);
CREATE INDEX idx_approval_status_identity_workspace on approval_requests(status, normalized_identity_key, workspace);
CREATE INDEX idx_approval_source_group_status on approval_requests(oauth_source, queue_group_id, status);
CREATE INDEX idx_approval_status_last_seen on approval_requests(status, last_seen_at desc, request_id desc);
CREATE INDEX idx_approval_status_harness_last_seen on approval_requests(status, harness, last_seen_at desc, request_id desc);
CREATE INDEX idx_approval_harness_status on approval_requests(harness, status);
CREATE INDEX idx_approval_artifact_hash on approval_requests(artifact_hash);
CREATE INDEX idx_approval_workspace_status on approval_requests(workspace, status);
CREATE INDEX idx_approval_policy_action on approval_requests(policy_action);
CREATE INDEX idx_approval_status_watch_last_seen on approval_requests(status, watch_only_observation, last_seen_at desc, request_id desc);
CREATE INDEX idx_approval_resolution on approval_requests(resolution_action, resolved_at);
CREATE INDEX idx_guard_review_outbox_ready
        on guard_review_outbox_events (
          oauth_source, oauth_subject_hash, workspace_id, machine_id,
          machine_installation_id, binding_status, next_attempt_at, stream_sequence
        )
        ;
CREATE INDEX idx_guard_review_outbox_quarantine
        on guard_review_outbox_events (binding_status, quarantine_reason, stream_sequence)
        ;
CREATE INDEX idx_guard_review_outbox_empty_payload_digest
        on guard_review_outbox_events (payload_hash) where payload_hash = ''
        ;
CREATE TRIGGER guard_approval_oauth_source_immutable
        before update of oauth_source on approval_requests
        when old.oauth_source is not null and new.oauth_source is not old.oauth_source
        begin
          select raise(abort, 'approval OAuth source is immutable');
        end;
CREATE TRIGGER guard_review_outbox_wake_after_insert
        after insert on guard_review_outbox_events
        begin
          update guard_review_outbox_wake_state
          set generation = generation + 1 where singleton = 1;
        end;
CREATE TRIGGER guard_review_outbox_wake_after_update
        after update on guard_review_outbox_events
        when old.binding_status is not new.binding_status
          or old.next_attempt_at is not new.next_attempt_at
          or old.acknowledged_at is not new.acknowledged_at
          or old.attempt_count is not new.attempt_count
          or old.payload_hash is not new.payload_hash
          or old.oauth_source is not new.oauth_source
          or old.oauth_subject_hash is not new.oauth_subject_hash
          or old.workspace_id is not new.workspace_id
          or old.machine_id is not new.machine_id
          or old.machine_installation_id is not new.machine_installation_id
        begin
          update guard_review_outbox_wake_state
          set generation = generation + 1 where singleton = 1;
        end;
CREATE TRIGGER guard_review_outbox_wake_after_delete
        after delete on guard_review_outbox_events
        begin
          update guard_review_outbox_wake_state
          set generation = generation + 1 where singleton = 1;
        end;
CREATE TRIGGER guard_review_outbox_after_insert
        after insert on approval_requests
        begin
          insert into guard_review_outbox_request_sequences (
            local_request_id, last_sequence, updated_at
          ) values (new.request_id, 1, coalesce(new.last_seen_at, new.created_at))
          on conflict(local_request_id) do update set
            last_sequence = guard_review_outbox_request_sequences.last_sequence + 1,
            updated_at = excluded.updated_at;
          insert into guard_review_outbox_events (
            event_id, local_request_id, request_sequence, event_type,
            event_schema_version, payload_json, payload_hash, occurred_at,
            oauth_source, binding_status, quarantine_reason
          ) values (
            lower(hex(randomblob(16))),
            new.request_id,
            (select last_sequence from guard_review_outbox_request_sequences
             where local_request_id = new.request_id),
            'review.request.created',
            1,
            json_object(
      'schema', 'guard-cloud-review-event-v2',
      'localRequestId', new.request_id,
      'eventType', 'review.request.created',
      'occurredAt', coalesce(new.resolved_at, new.last_seen_at, new.created_at),
      'status', new.status,
      'resolutionAction', new.resolution_action,
      'resolutionScope', new.resolution_scope,
      'reason', new.reason,
      'oauthSource', new.oauth_source,
      'requestSnapshot', json_object(
        'request_id', new.request_id,
        'harness', new.harness,
        'artifact_id', new.artifact_id,
        'artifact_name', new.artifact_name,
        'artifact_type', new.artifact_type,
        'artifact_hash', new.artifact_hash,
        'publisher', new.publisher,
        'policy_action', new.policy_action,
        'recommended_scope', new.recommended_scope,
        'changed_fields_json', new.changed_fields_json,
        'source_scope', new.source_scope,
        'oauth_source', new.oauth_source,
        'config_path', new.config_path,
        'workspace', new.workspace,
        'launch_target', new.launch_target,
        'normalized_identity_key', new.normalized_identity_key,
        'action_identity', new.action_identity,
        'queue_group_id', new.queue_group_id,
        'dedupe_count', new.dedupe_count,
        'last_seen_at', new.last_seen_at,
        'transport', new.transport,
        'risk_summary', new.risk_summary,
        'risk_signals_json', new.risk_signals_json,
        'artifact_label', new.artifact_label,
        'source_label', new.source_label,
        'trigger_summary', new.trigger_summary,
        'why_now', new.why_now,
        'launch_summary', new.launch_summary,
        'risk_headline', new.risk_headline,
        'action_envelope_json', new.action_envelope_json,
        'decision_v2_json', new.decision_v2_json,
        'fallback_cli_command', new.fallback_cli_command,
        'scanner_evidence_json', new.scanner_evidence_json,
        'browser_intent_json', new.browser_intent_json,
        'continuation_snapshot_json', new.continuation_snapshot_json,
        'desktop_notified_at', new.desktop_notified_at,
        'raw_command_text', new.raw_command_text,
        'guard_version', new.guard_version,
        'first_seen_guard_version', new.first_seen_guard_version,
        'last_seen_guard_version', new.last_seen_guard_version,
        'watch_only_observation', new.watch_only_observation,
        'review_command', new.review_command,
        'approval_url', new.approval_url,
        'status', new.status,
        'resolution_action', new.resolution_action,
        'resolution_scope', new.resolution_scope,
        'reason', new.reason,
        'created_at', new.created_at,
        'resolved_at', new.resolved_at
      )
    ),
            '',
            coalesce(new.last_seen_at, new.created_at),
            new.oauth_source,
            'quarantined',
            'identity_incomplete'
          );
        end;
CREATE TRIGGER guard_review_outbox_after_update
        after update on approval_requests
        begin
          insert into guard_review_outbox_request_sequences (
            local_request_id, last_sequence, updated_at
          ) values (new.request_id, 1, coalesce(new.resolved_at, new.last_seen_at, new.created_at))
          on conflict(local_request_id) do update set
            last_sequence = guard_review_outbox_request_sequences.last_sequence + 1,
            updated_at = excluded.updated_at;
          insert into guard_review_outbox_events (
            event_id, local_request_id, request_sequence, event_type,
            event_schema_version, payload_json, payload_hash, occurred_at,
            oauth_source, oauth_subject_hash, workspace_id, machine_id,
            machine_installation_id, binding_status, quarantine_reason
          ) values (
            lower(hex(randomblob(16))),
            new.request_id,
            (select last_sequence from guard_review_outbox_request_sequences
             where local_request_id = new.request_id),
            case when old.status <> new.status then 'review.request.resolved' else 'review.request.refreshed' end,
            1,
            case when old.status <> new.status then json_object(
      'schema', 'guard-cloud-review-event-v2',
      'localRequestId', new.request_id,
      'eventType', 'review.request.resolved',
      'occurredAt', coalesce(new.resolved_at, new.last_seen_at, new.created_at),
      'status', new.status,
      'resolutionAction', new.resolution_action,
      'resolutionScope', new.resolution_scope,
      'reason', new.reason,
      'oauthSource', new.oauth_source,
      'requestSnapshot', json_object(
        'request_id', new.request_id,
        'harness', new.harness,
        'artifact_id', new.artifact_id,
        'artifact_name', new.artifact_name,
        'artifact_type', new.artifact_type,
        'artifact_hash', new.artifact_hash,
        'publisher', new.publisher,
        'policy_action', new.policy_action,
        'recommended_scope', new.recommended_scope,
        'changed_fields_json', new.changed_fields_json,
        'source_scope', new.source_scope,
        'oauth_source', new.oauth_source,
        'config_path', new.config_path,
        'workspace', new.workspace,
        'launch_target', new.launch_target,
        'normalized_identity_key', new.normalized_identity_key,
        'action_identity', new.action_identity,
        'queue_group_id', new.queue_group_id,
        'dedupe_count', new.dedupe_count,
        'last_seen_at', new.last_seen_at,
        'transport', new.transport,
        'risk_summary', new.risk_summary,
        'risk_signals_json', new.risk_signals_json,
        'artifact_label', new.artifact_label,
        'source_label', new.source_label,
        'trigger_summary', new.trigger_summary,
        'why_now', new.why_now,
        'launch_summary', new.launch_summary,
        'risk_headline', new.risk_headline,
        'action_envelope_json', new.action_envelope_json,
        'decision_v2_json', new.decision_v2_json,
        'fallback_cli_command', new.fallback_cli_command,
        'scanner_evidence_json', new.scanner_evidence_json,
        'browser_intent_json', new.browser_intent_json,
        'continuation_snapshot_json', new.continuation_snapshot_json,
        'desktop_notified_at', new.desktop_notified_at,
        'raw_command_text', new.raw_command_text,
        'guard_version', new.guard_version,
        'first_seen_guard_version', new.first_seen_guard_version,
        'last_seen_guard_version', new.last_seen_guard_version,
        'watch_only_observation', new.watch_only_observation,
        'review_command', new.review_command,
        'approval_url', new.approval_url,
        'status', new.status,
        'resolution_action', new.resolution_action,
        'resolution_scope', new.resolution_scope,
        'reason', new.reason,
        'created_at', new.created_at,
        'resolved_at', new.resolved_at
      )
    ) else json_object(
      'schema', 'guard-cloud-review-event-v2',
      'localRequestId', new.request_id,
      'eventType', 'review.request.refreshed',
      'occurredAt', coalesce(new.resolved_at, new.last_seen_at, new.created_at),
      'status', new.status,
      'resolutionAction', new.resolution_action,
      'resolutionScope', new.resolution_scope,
      'reason', new.reason,
      'oauthSource', new.oauth_source,
      'requestSnapshot', json_object(
        'request_id', new.request_id,
        'harness', new.harness,
        'artifact_id', new.artifact_id,
        'artifact_name', new.artifact_name,
        'artifact_type', new.artifact_type,
        'artifact_hash', new.artifact_hash,
        'publisher', new.publisher,
        'policy_action', new.policy_action,
        'recommended_scope', new.recommended_scope,
        'changed_fields_json', new.changed_fields_json,
        'source_scope', new.source_scope,
        'oauth_source', new.oauth_source,
        'config_path', new.config_path,
        'workspace', new.workspace,
        'launch_target', new.launch_target,
        'normalized_identity_key', new.normalized_identity_key,
        'action_identity', new.action_identity,
        'queue_group_id', new.queue_group_id,
        'dedupe_count', new.dedupe_count,
        'last_seen_at', new.last_seen_at,
        'transport', new.transport,
        'risk_summary', new.risk_summary,
        'risk_signals_json', new.risk_signals_json,
        'artifact_label', new.artifact_label,
        'source_label', new.source_label,
        'trigger_summary', new.trigger_summary,
        'why_now', new.why_now,
        'launch_summary', new.launch_summary,
        'risk_headline', new.risk_headline,
        'action_envelope_json', new.action_envelope_json,
        'decision_v2_json', new.decision_v2_json,
        'fallback_cli_command', new.fallback_cli_command,
        'scanner_evidence_json', new.scanner_evidence_json,
        'browser_intent_json', new.browser_intent_json,
        'continuation_snapshot_json', new.continuation_snapshot_json,
        'desktop_notified_at', new.desktop_notified_at,
        'raw_command_text', new.raw_command_text,
        'guard_version', new.guard_version,
        'first_seen_guard_version', new.first_seen_guard_version,
        'last_seen_guard_version', new.last_seen_guard_version,
        'watch_only_observation', new.watch_only_observation,
        'review_command', new.review_command,
        'approval_url', new.approval_url,
        'status', new.status,
        'resolution_action', new.resolution_action,
        'resolution_scope', new.resolution_scope,
        'reason', new.reason,
        'created_at', new.created_at,
        'resolved_at', new.resolved_at
      )
    ) end,
            '',
            coalesce(new.resolved_at, new.last_seen_at, new.created_at),
            coalesce((
      select oauth_source
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ), new.oauth_source),
            (
      select oauth_subject_hash
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ),
            (
      select workspace_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ),
            (
      select machine_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ),
            (
      select machine_installation_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ),
            case when (
      select oauth_subject_hash
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ) is not null and (
      select workspace_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ) is not null and (
      select machine_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ) is not null and (
      select machine_installation_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ) is not null then 'ready' else 'quarantined' end,
            case when (
      select oauth_subject_hash
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ) is not null and (
      select workspace_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ) is not null and (
      select machine_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ) is not null and (
      select machine_installation_id
      from guard_review_outbox_request_sequences
      where local_request_id = new.request_id
    ) is not null then null else 'identity_incomplete' end
          );
        end;
CREATE INDEX idx_receipts_timestamp_harness on runtime_receipts(timestamp, harness);
CREATE INDEX idx_receipts_timestamp_desc on runtime_receipts(timestamp desc);
CREATE INDEX idx_receipts_harness_timestamp_desc on runtime_receipts(harness, timestamp desc);
CREATE INDEX idx_receipts_harness_artifact_timestamp_desc on runtime_receipts(harness, artifact_id, timestamp desc);
CREATE INDEX idx_receipts_approval_request_decision on runtime_receipts(approval_request_id, policy_decision);
