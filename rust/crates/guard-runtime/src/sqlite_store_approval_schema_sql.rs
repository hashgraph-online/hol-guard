//! Exact historical approval/outbox schema declarations (no execution policy).

use crate::sqlite_schema_literals as shared;

pub(super) const APPROVAL_BASE: &str = r#"
        create table if not exists approval_requests (
          request_id text primary key,
          harness text not null,
          artifact_id text not null,
          artifact_name text not null,
          artifact_type text not null,
          artifact_hash text not null,
          publisher text,
          policy_action text not null,
          recommended_scope text not null,
          changed_fields_json text not null,
          source_scope text not null,
          oauth_source text,
          config_path text not null,
          workspace text,
          launch_target text,
          normalized_identity_key text,
          action_identity text,
          queue_group_id text,
          dedupe_count integer not null default 1,
          last_seen_at text,
          transport text,
          risk_summary text,
          risk_signals_json text not null default '[]',
          artifact_label text,
          source_label text,
          trigger_summary text,
          why_now text,
          launch_summary text,
          risk_headline text,
          action_envelope_json text,
          decision_v2_json text,
          fallback_cli_command text,
          scanner_evidence_json text not null default '[]',
          browser_intent_json text,
          desktop_notified_at text,
          raw_command_text text,
          continuation_snapshot_json text,
          extension_allow_hint_json text,
          guard_version text,
          first_seen_guard_version text,
          last_seen_guard_version text,
          watch_only_observation integer not null default 0,
          review_command text not null,
          approval_url text not null,
          status text not null,
          resolution_action text,
          resolution_scope text,
          reason text,
          created_at text not null,
          resolved_at text
        )
        "#;
pub(super) const APPROVAL_COLUMNS: &[(&str, &str)] = &[
    ("artifact_type", "text not null default 'artifact'"),
    ("launch_target", "text"),
    ("transport", "text"),
    ("risk_summary", "text"),
    ("risk_signals_json", "text not null default '[]'"),
    ("artifact_label", "text"),
    ("source_label", "text"),
    ("trigger_summary", "text"),
    ("why_now", "text"),
    ("launch_summary", "text"),
    ("risk_headline", "text"),
    ("action_envelope_json", "text"),
    ("decision_v2_json", "text"),
    ("workspace", "text"),
    ("normalized_identity_key", "text"),
    ("action_identity", "text"),
    ("queue_group_id", "text"),
    ("dedupe_count", "integer not null default 1"),
    ("last_seen_at", "text"),
    ("fallback_cli_command", "text"),
    ("scanner_evidence_json", "text not null default '[]'"),
    ("browser_intent_json", "text"),
    ("desktop_notified_at", "text"),
    ("raw_command_text", "text"),
    ("continuation_snapshot_json", "text"),
    ("extension_allow_hint_json", "text"),
];
#[cfg(test)]
pub(super) const WATCH_ONLY: &str = r#"
        update approval_requests
        set watch_only_observation = 1
        where exists (
              select 1
              from json_each(coalesce(scanner_evidence_json, '[]'))
              where json_extract(value, '$.source') = 'observe_mode_inbox'
          )
        "#;
#[cfg(test)]
pub(super) const REOPEN_WAIT_TIMEOUT: &str = r#"
                update approval_requests
                set status = 'pending', reason = null, resolved_at = null
                where status = 'expired' and reason = 'Expired after waiting for review.'
                "#;
pub(super) const APPROVAL_INDEXES: &[&str] = &[
    r#"create index if not exists idx_approval_status_created on approval_requests(status, created_at desc)"#,
    r#"create index if not exists idx_approval_status_harness_created on approval_requests(status, harness, created_at desc)"#,
    r#"create index if not exists idx_approval_status_identity_workspace on approval_requests(status, normalized_identity_key, workspace)"#,
    r#"create index if not exists idx_approval_source_group_status on approval_requests(oauth_source, queue_group_id, status)"#,
    r#"create index if not exists idx_approval_status_last_seen on approval_requests(status, last_seen_at desc, request_id desc)"#,
    r#"create index if not exists idx_approval_status_harness_last_seen on approval_requests(status, harness, last_seen_at desc, request_id desc)"#,
    r#"create index if not exists idx_approval_harness_status on approval_requests(harness, status)"#,
    r#"create index if not exists idx_approval_artifact_hash on approval_requests(artifact_hash)"#,
    r#"create index if not exists idx_approval_workspace_status on approval_requests(workspace, status)"#,
    r#"create index if not exists idx_approval_policy_action on approval_requests(policy_action)"#,
    r#"create index if not exists idx_approval_status_watch_last_seen on approval_requests(status, watch_only_observation, last_seen_at desc, request_id desc)"#,
    r#"create index if not exists idx_approval_resolution on approval_requests(resolution_action, resolved_at)"#,
];
pub(super) const OUTBOX: &[&str] = &[
    shared::APPROVAL_OUTBOX_0,
    shared::APPROVAL_OUTBOX_1,
    shared::APPROVAL_OUTBOX_2,
    shared::APPROVAL_OUTBOX_3,
    shared::APPROVAL_OUTBOX_4,
    shared::APPROVAL_OUTBOX_5,
    shared::APPROVAL_OUTBOX_6,
    shared::APPROVAL_OUTBOX_7,
    r#"
        insert or ignore into guard_review_outbox_wake_state (singleton, generation)
        values (1, 0)
        "#,
    r#"
        create trigger if not exists guard_review_outbox_wake_after_insert
        after insert on guard_review_outbox_events
        begin
          update guard_review_outbox_wake_state
          set generation = generation + 1 where singleton = 1;
        end
    "#,
    shared::APPROVAL_OUTBOX_10,
    r#"
        create trigger if not exists guard_review_outbox_wake_after_delete
        after delete on guard_review_outbox_events
        begin
          update guard_review_outbox_wake_state
          set generation = generation + 1 where singleton = 1;
        end
    "#,
];
pub(super) const MIGRATE_MARKER: &str = r#"insert into sync_state (state_key, payload_json, updated_at) values (?, '{"migrated":true}', ?)"#;
#[cfg(test)]
pub(super) const RETIRED_ROWS: &str = r#"
            select sequence, local_request_id, changed_at, oauth_source,
                   oauth_subject_hash, workspace_id, machine_id, machine_installation_id,
                   attempt_count, next_attempt_at, last_error
            from guard_live_request_outbox order by sequence
            "#;
#[cfg(test)]
pub(super) const RETIRED_EVENT: &str = r#"
                insert or ignore into guard_review_outbox_events (
                  event_id, local_request_id, request_sequence, event_type,
                  event_schema_version, payload_json, payload_hash, occurred_at,
                  oauth_source, oauth_subject_hash, workspace_id, machine_id,
                  machine_installation_id, binding_status, quarantine_reason,
                  attempt_count, next_attempt_at, last_error
                ) values (?, ?, ?, 'review.request.snapshot_migrated', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                "#;
#[cfg(test)]
pub(super) const RETIRED_SEQUENCE: &str = r#"
                insert into guard_review_outbox_request_sequences (
                  local_request_id, last_sequence, updated_at, oauth_source,
                  oauth_subject_hash, workspace_id, machine_id, machine_installation_id
                ) values (?, ?, ?, ?, ?, ?, ?, ?)
                on conflict(local_request_id) do update set
                  last_sequence = max(last_sequence, excluded.last_sequence), updated_at = excluded.updated_at
                "#;
