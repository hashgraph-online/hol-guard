//! Frozen receipt-owned declarations, preserving the existing SQLite objects.
//! This is not the complete store bootstrap or the recovery snapshot.

pub(super) const BASE: &str = r#"
            create table if not exists runtime_receipts (
              receipt_id text primary key,
              harness text not null,
              artifact_id text not null,
              artifact_hash text not null,
              policy_decision text not null,
              capabilities_summary text not null default '',
              changed_capabilities_json text not null,
              provenance_summary text not null,
              user_override text,
              artifact_name text,
              source_scope text,
              scanner_evidence_json text not null default '[]',
              timestamp text not null,
              raw_command_text text
            )
            "#;
pub(super) const ENVELOPE: &str = r#"
            create table if not exists runtime_receipt_envelopes (
              receipt_id text primary key references runtime_receipts(receipt_id) on delete cascade,
              envelope_full_json text,
              envelope_redacted_json text not null
            )
            "#;
pub(super) const BINDING_COLUMN: &str = r#"command_extensions_json text check (command_extensions_json is null or length(command_extensions_json) between 2 and 2048)"#;
pub(super) const NATIVE: &[&str] = &[
    r#"
    create table if not exists native_hook_decision_receipts (
      decision_id text primary key,
      schema text not null check (schema = 'guard-native-hook-decision-receipt.v1'),
      version integer not null check (version = 1),
      authority text not null check (authority = 'rust'),
      request_id text not null,
      request_digest text not null,
      harness text not null,
      event_name text not null check (event_name in ('PreToolUse', 'PostToolUse')),
      payload_kind text not null,
      policy_generation integer not null,
      policy_digest text,
      rule_digest text,
      runtime_identity text,
      decision text not null check (decision in ('allow', 'deny')),
      model_output_action text not null,
      policy_action text,
      observed_policy_action text,
      reason_code text not null,
      workspace_bound integer not null check (workspace_bound in (0, 1)),
      source_ref_external_allowed integer not null check (source_ref_external_allowed in (0, 1)),
      reviewed_output_sha256 text,
      observe_mode integer not null check (observe_mode in (0, 1)),
      deadline_budget_ms integer,
      command_extensions_json text check (command_extensions_json is null or length(command_extensions_json) between 2 and 2048),
      
      recorded_at text not null
    )
    "#,
    r#"
    create table if not exists native_prompt_decision_receipts (
      decision_id text primary key,
      schema text not null check (schema = 'guard-native-hook-decision-receipt.v1'),
      version integer not null check (version = 1),
      authority text not null check (authority = 'rust'),
      request_id text not null,
      request_digest text not null,
      harness text not null,
      event_name text not null check (event_name = 'UserPromptSubmit'),
      payload_kind text not null,
      policy_generation integer not null,
      policy_digest text,
      rule_digest text,
      runtime_identity text,
      decision text not null check (decision in ('allow', 'deny')),
      model_output_action text not null,
      policy_action text,
      observed_policy_action text,
      reason_code text not null,
      workspace_bound integer not null check (workspace_bound in (0, 1)),
      source_ref_external_allowed integer not null check (source_ref_external_allowed in (0, 1)),
      reviewed_output_sha256 text,
      observe_mode integer not null check (observe_mode in (0, 1)),
      deadline_budget_ms integer,
      command_extensions_json text check (command_extensions_json is null or length(command_extensions_json) between 2 and 2048),
      prompt_risk_classes_json text not null check (length(prompt_risk_classes_json) between 2 and 256),
      recorded_at text not null
    )
    "#,
    r#"
        create index if not exists idx_native_hook_decision_receipts_recorded_at
        on native_hook_decision_receipts (recorded_at)
        "#,
    r#"
        create index if not exists idx_native_prompt_decision_receipts_recorded_at
        on native_prompt_decision_receipts (recorded_at)
        "#,
];
#[cfg(test)]
pub(super) const NATIVE_LEGACY_MARKERS: &[&str] = &[
    r#"insert or ignore into schema_migrations (version, applied_at) values (26, datetime('now'))"#,
    r#"insert or ignore into schema_migrations (version, applied_at) values (29, datetime('now'))"#,
];
#[cfg(test)]
pub(super) const V5: &[&str] = &[
    r#"
            insert into runtime_receipt_envelopes (receipt_id, envelope_full_json, envelope_redacted_json)
            select receipt_id, action_envelope_json, '{}'
            from runtime_receipts
            where action_envelope_json is not null
              and not exists (
                select 1 from runtime_receipt_envelopes
                where runtime_receipt_envelopes.receipt_id = runtime_receipts.receipt_id
              )
            "#,
    r#"drop table if exists runtime_receipts_new"#,
    r#"
            create table runtime_receipts_new (
              receipt_id text primary key,
              harness text not null,
              artifact_id text not null,
              artifact_hash text not null,
              policy_decision text not null,
              capabilities_summary text not null default '',
              changed_capabilities_json text not null,
              provenance_summary text not null,
              user_override text,
              artifact_name text,
              source_scope text,
              scanner_evidence_json text not null default '[]',
              timestamp text not null,
              diff_summary text,
              approval_source text,
              approval_request_id text,
              raw_command_text text
            )
            "#,
    r#"
            insert into runtime_receipts_new (
              rowid, receipt_id, harness, artifact_id, artifact_hash, policy_decision,
              capabilities_summary, changed_capabilities_json, provenance_summary, user_override,
              artifact_name, source_scope, scanner_evidence_json, timestamp, diff_summary,
              approval_source, approval_request_id, raw_command_text
            )
            select
              rowid, receipt_id, harness, artifact_id, artifact_hash, policy_decision,
              capabilities_summary, changed_capabilities_json, provenance_summary, user_override,
              artifact_name, source_scope, scanner_evidence_json, timestamp, diff_summary,
              approval_source, null, null
            from runtime_receipts
            "#,
    r#"drop table runtime_receipts"#,
    r#"alter table runtime_receipts_new rename to runtime_receipts"#,
];
pub(super) const RECEIPT_INDEXES: &[&str] = &[
    r#"create index if not exists idx_receipts_timestamp_harness on runtime_receipts(timestamp, harness)"#,
    r#"create index if not exists idx_receipts_timestamp_desc on runtime_receipts(timestamp desc)"#,
    r#"create index if not exists idx_receipts_harness_timestamp_desc on runtime_receipts(harness, timestamp desc)"#,
    r#"create index if not exists idx_receipts_harness_artifact_timestamp_desc on runtime_receipts(harness, artifact_id, timestamp desc)"#,
    r#"create index if not exists idx_receipts_approval_request_decision on runtime_receipts(approval_request_id, policy_decision)"#,
];
pub(super) const ROLLUP: &[&str] = &[
    r#"
        create table if not exists receipt_aggregate_totals (
          totals_key text primary key,
          total integer not null default 0,
          allowed integer not null default 0,
          blocked integer not null default 0,
          reviewed integer not null default 0,
          first_activity_at text,
          last_activity_at text
        )
        "#,
    r#"
        create table if not exists receipt_daily_rollups (
          day_key text primary key,
          total integer not null default 0,
          allowed integer not null default 0,
          blocked integer not null default 0,
          reviewed integer not null default 0
        )
        "#,
    r#"
        create table if not exists receipt_harness_rollups (
          harness text primary key,
          total integer not null default 0,
          allowed integer not null default 0,
          blocked integer not null default 0,
          reviewed integer not null default 0
        )
        "#,
    r#"
        create table if not exists receipt_artifact_rollups (
          artifact_key text primary key,
          total integer not null default 0,
          allowed integer not null default 0,
          blocked integer not null default 0,
          reviewed integer not null default 0
        )
        "#,
    r#"
        create table if not exists receipt_rollup_actions (
          receipt_id text primary key references runtime_receipts(receipt_id) on delete cascade,
          policy_decision text not null,
          dirty integer not null default 0 check (dirty in (0, 1))
        )
        "#,
    r#"drop trigger if exists receipt_rollup_approval_update_dirty"#,
    r#"
        create trigger if not exists receipt_rollup_runtime_insert_dirty
        after insert on runtime_receipts
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          values (new.receipt_id, new.policy_decision, 1)
          on conflict(receipt_id) do update set dirty = 1;
        end
        "#,
    r#"
        create trigger if not exists receipt_rollup_runtime_authority_dirty
        after update of policy_decision, approval_request_id on runtime_receipts
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          values (new.receipt_id, old.policy_decision, 1)
          on conflict(receipt_id) do update set dirty = 1;
        end
        "#,
    r#"
        create trigger if not exists receipt_rollup_envelope_insert_dirty
        after insert on runtime_receipt_envelopes
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.receipt_id = new.receipt_id
          on conflict(receipt_id) do update set dirty = 1;
        end
        "#,
    r#"
        create trigger if not exists receipt_rollup_envelope_update_dirty
        after update of envelope_full_json, envelope_redacted_json on runtime_receipt_envelopes
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.receipt_id = new.receipt_id
          on conflict(receipt_id) do update set dirty = 1;
        end
        "#,
    r#"
        create trigger if not exists receipt_rollup_envelope_delete_dirty
        after delete on runtime_receipt_envelopes
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.receipt_id = old.receipt_id
          on conflict(receipt_id) do update set dirty = 1;
        end
        "#,
    r#"
        create trigger if not exists receipt_rollup_approval_insert_dirty
        after insert on approval_requests
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.approval_request_id = new.request_id
          on conflict(receipt_id) do update set dirty = 1;
        end
        "#,
    r#"
        create trigger receipt_rollup_approval_update_dirty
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
        end
        "#,
    r#"
        create trigger if not exists receipt_rollup_approval_delete_dirty
        after delete on approval_requests
        begin
          insert into receipt_rollup_actions (receipt_id, policy_decision, dirty)
          select r.receipt_id, r.policy_decision, 1
          from runtime_receipts r
          where r.approval_request_id = old.request_id
          on conflict(receipt_id) do update set dirty = 1;
        end
        "#,
];
pub(super) const ROLLUP_INDEXES: &[&str] = &[
    r#"create index if not exists idx_receipt_daily_rollups_day on receipt_daily_rollups(day_key)"#,
    r#"create index if not exists idx_receipt_harness_rollups_total on receipt_harness_rollups(total desc)"#,
    r#"create index if not exists idx_receipt_artifact_rollups_total on receipt_artifact_rollups(total desc)"#,
    r#"create index if not exists idx_receipt_rollup_actions_dirty on receipt_rollup_actions(dirty) where dirty = 1"#,
];
