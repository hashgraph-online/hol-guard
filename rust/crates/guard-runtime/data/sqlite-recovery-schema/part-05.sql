CREATE TRIGGER receipt_rollup_runtime_insert_dirty
        after insert on runtime_receipts
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          values (new.receipt_id, new.policy_decision, 1)
          on conflict(receipt_id) do update set dirty = 1;
        end;
CREATE TRIGGER receipt_rollup_runtime_authority_dirty
        after update of policy_decision, approval_request_id on runtime_receipts
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          values (new.receipt_id, old.policy_decision, 1)
          on conflict(receipt_id) do update set dirty = 1;
        end;
CREATE TRIGGER receipt_rollup_envelope_insert_dirty
        after insert on runtime_receipt_envelopes
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.receipt_id = new.receipt_id
          on conflict(receipt_id) do update set dirty = 1;
        end;
CREATE TRIGGER receipt_rollup_envelope_update_dirty
        after update of envelope_full_json, envelope_redacted_json on runtime_receipt_envelopes
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.receipt_id = new.receipt_id
          on conflict(receipt_id) do update set dirty = 1;
        end;
CREATE TRIGGER receipt_rollup_envelope_delete_dirty
        after delete on runtime_receipt_envelopes
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.receipt_id = old.receipt_id
          on conflict(receipt_id) do update set dirty = 1;
        end;
CREATE TRIGGER receipt_rollup_approval_insert_dirty
        after insert on approval_requests
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.approval_request_id = new.request_id
          on conflict(receipt_id) do update set dirty = 1;
        end;
CREATE TRIGGER receipt_rollup_approval_update_dirty
        after update of status, resolution_action, resolved_at, policy_action,
                        decision_v2_json, action_envelope_json on approval_requests
        when old.status is not new.status
          or old.resolution_action is not new.resolution_action
          or old.resolved_at is not new.resolved_at
          or old.policy_action is not new.policy_action
          or old.decision_v2_json is not new.decision_v2_json
          or old.action_envelope_json is not new.action_envelope_json
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.approval_request_id = new.request_id
          on conflict(receipt_id) do update set dirty = 1;
        end;
CREATE TRIGGER receipt_rollup_approval_delete_dirty
        after delete on approval_requests
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.approval_request_id = old.request_id
          on conflict(receipt_id) do update set dirty = 1;
        end;
CREATE INDEX idx_receipt_daily_rollups_day on receipt_daily_rollups(day_key);
CREATE INDEX idx_receipt_harness_rollups_total on receipt_harness_rollups(total desc);
CREATE INDEX idx_receipt_artifact_rollups_total on receipt_artifact_rollups(total desc);
CREATE INDEX idx_receipt_rollup_actions_dirty on receipt_rollup_actions(dirty) where dirty = 1;
CREATE INDEX idx_policy_decisions_artifact_harness on policy_decisions (harness, artifact_id) where scope = 'artifact';
CREATE INDEX idx_policy_decisions_source on policy_decisions (source);
CREATE INDEX idx_guard_review_outbox_request_sequences_binding on guard_review_outbox_request_sequences (oauth_source, oauth_subject_hash, workspace_id, machine_id, machine_installation_id, local_request_id);
CREATE INDEX idx_guard_review_outbox_unacked_ready on guard_review_outbox_events (oauth_source, oauth_subject_hash, workspace_id, machine_id, machine_installation_id, stream_sequence, next_attempt_at, occurred_at, attempt_count, last_error, binding_status, acknowledged_at) where binding_status = 'ready' and acknowledged_at is null;
CREATE INDEX idx_guard_review_outbox_ready_sequence on guard_review_outbox_events (oauth_source, oauth_subject_hash, workspace_id, machine_id, machine_installation_id, stream_sequence) where binding_status = 'ready';
CREATE INDEX idx_guard_review_outbox_quarantined_diag on guard_review_outbox_events (binding_status, quarantine_reason, oauth_source, workspace_id, stream_sequence) where binding_status = 'quarantined';
CREATE INDEX idx_approval_created on approval_requests (created_at desc);
CREATE INDEX idx_approval_last_seen on approval_requests (last_seen_at desc, request_id desc);
commit;
