-- Regenerate with scripts/generate_sqlite_recovery_schema.py
pragma auto_vacuum=incremental;
pragma foreign_keys=off;
begin;
CREATE TABLE harness_installations (
              harness text primary key,
              active integer not null,
              workspace text,
              config_path text,
              metadata_json text not null default '{}',
              updated_at text not null
            );
CREATE TABLE artifact_snapshots (
              artifact_id text not null,
              harness text not null,
              snapshot_json text not null,
              artifact_hash text not null,
              recorded_at text not null,
              primary key (artifact_id, harness)
            );
CREATE TABLE artifact_hashes (
              artifact_id text not null,
              harness text not null,
              artifact_hash text not null,
              recorded_at text not null
            );
CREATE TABLE artifact_diffs (
              diff_id integer primary key autoincrement,
              artifact_id text not null,
              harness text not null,
              changed_fields_json text not null,
              previous_hash text,
              current_hash text not null,
              recorded_at text not null
            );
CREATE TABLE artifact_capabilities (
              artifact_id text not null,
              harness text not null,
              capability_json text not null,
              updated_at text not null,
              primary key (artifact_id, harness)
            );
CREATE TABLE provenance_cache (
              artifact_hash text primary key,
              payload_json text not null,
              updated_at text not null
            );
CREATE TABLE artifact_inventory (
              artifact_id text not null,
              harness text not null,
              artifact_name text not null,
              artifact_type text not null,
              source_scope text not null,
              config_path text not null,
              publisher text,
              origin_url text,
              launch_command text,
              transport text,
              first_seen_at text not null,
              last_seen_at text not null,
              last_changed_at text,
              last_approved_at text,
              removed_at text,
              present integer not null default 1,
              last_policy_action text not null,
              artifact_hash text not null,
              primary key (artifact_id, harness)
            );
CREATE TABLE policy_decisions (
              decision_id integer primary key autoincrement,
              harness text not null,
              scope text not null,
              artifact_id text,
              artifact_hash text,
              workspace text,
              publisher text,
              action text not null,
              reason text,
              owner text,
              source text not null default 'local',
              expires_at text,
              policy_document_schema_version text,
              policy_document_id text,
              policy_document_digest text,
              policy_rule_id text,
              policy_provenance_json text,
              updated_at text not null
            , integrity_version integer, integrity_generation integer, payload_hash text, payload_mac text, integrity_key_id text, signed_at text);
CREATE TABLE runtime_receipts (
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
            , diff_summary text, approval_source text, approval_request_id text);
CREATE TABLE runtime_receipt_envelopes (
              receipt_id text primary key references runtime_receipts(receipt_id) on delete cascade,
              envelope_full_json text,
              envelope_redacted_json text not null
            );
CREATE TABLE publisher_cache (
              publisher_key text primary key,
              payload_json text not null,
              updated_at text not null
            );
CREATE TABLE sync_state (
              state_key text primary key,
              payload_json text not null,
              updated_at text not null
            );
CREATE TABLE guard_devices (
              device_key text primary key,
              installation_id text not null,
              device_label text not null,
              created_at text not null,
              updated_at text not null
            );
CREATE TABLE schema_migrations (
              version integer primary key,
              applied_at text not null
            );
CREATE TABLE guard_events (
              event_id integer primary key autoincrement,
              event_name text not null,
              payload_json text not null,
              occurred_at text not null
            );
CREATE TABLE guard_exact_cloud_review_receipts (
              receipt_id text primary key,
              request_id text not null,
              claimed_at text not null
            );
CREATE TABLE guard_local_once_approvals (
              approval_id text primary key,
              request_id text not null,
              harness text not null,
              artifact_id text not null,
              artifact_hash text not null,
              workspace text,
              publisher text,
              action text not null,
              created_at text not null,
              expires_at text not null,
              claimed_at text,
              integrity_version integer,
              payload_hash text,
              payload_mac text,
              integrity_key_id text,
              signed_at text,
              authority_kind text
            );
CREATE TABLE guard_approval_authority_revision (
              singleton integer primary key check (singleton = 1),
              revision integer not null
            );
CREATE TABLE guard_cloud_events (
              event_id text primary key,
              idempotency_key text not null unique,
              event_type text not null,
              payload_json text not null,
              occurred_at text not null,
              uploaded_at text
            );
CREATE TABLE guard_runtime_state (
              state_key text primary key,
              session_id text not null,
              daemon_host text not null,
              daemon_port integer not null,
              started_at text not null,
              last_heartbeat_at text not null
            );
CREATE TABLE scanner_cache (
              scanner_name text not null,
              target_id text not null,
              cache_key text not null,
              input_content_hash text not null,
              scanner_version text not null,
              payload_json text not null,
              updated_at text not null,
              primary key (scanner_name, target_id)
            );
CREATE TABLE managed_installs (
              harness text primary key,
              active integer not null,
              workspace text,
              manifest_json text not null,
              updated_at text not null
            );
CREATE TABLE guard_sessions (
              session_id text primary key,
              harness text not null,
              surface text not null,
              status text not null,
              client_name text not null,
              client_title text,
              client_version text,
              workspace text,
              capabilities_json text not null default '[]',
              created_at text not null,
              updated_at text not null
            );
CREATE TABLE guard_operations (
              operation_id text primary key,
              session_id text not null,
              harness text not null,
              operation_type text not null,
              status text not null,
              approval_request_ids_json text not null default '[]',
              resume_token text,
              metadata_json text not null default '{}',
              created_at text not null,
              updated_at text not null
            );
CREATE TABLE guard_operation_items (
              item_id text primary key,
              operation_id text not null,
              item_type text not null,
              lifecycle text not null,
              payload_json text not null default '{}',
              created_at text not null
            );
CREATE TABLE guard_client_attachments (
              client_id text primary key,
              surface text not null,
              session_id text,
              metadata_json text not null default '{}',
              lease_id text not null default '',
              lease_expires_at text,
              attached_at text not null,
              last_seen_at text not null
            );
CREATE TABLE guard_surface_opens (
              surface text not null,
              open_key text not null,
              opened_at text not null,
              primary key (surface, open_key)
            );
CREATE TABLE guard_request_read_state (
              request_id text primary key,
              read_at text not null
            );
CREATE TABLE guard_request_resumes (
          request_id text primary key,
          operation_id text,
          harness text not null,
          resolution_action text,
          strategy text not null,
          supported integer not null default 0,
          status text not null,
          thread_id text,
          reason text,
          message text,
          last_error text,
          attempt_count integer not null default 0,
          created_at text not null,
          updated_at text not null,
          last_attempt_at text,
          sent_at text,
          continuation_contract_version text,
          continuation_capability text,
          continuation_status text,
          continuation_reason text,
          continuation_evidence_json text not null default '[]',
          continuation_offer_hash text,
          continuation_action text,
          continuation_completed_at text,
          continuation_cancelled_at text
        );
CREATE TABLE guard_connect_states (
          request_id text primary key,
          sync_url text not null,
          allowed_origin text not null,
          status text not null,
          milestone text not null,
          reason text,
          created_at text not null,
          updated_at text not null,
          expires_at text not null,
          completed_at text,
          proof_json text not null default '{}'
        );
CREATE TABLE guard_connect_requests (
          request_id text primary key,
          sync_url text not null,
          allowed_origin text not null,
          pairing_secret_hash text not null,
          status text not null,
          created_at text not null,
          expires_at text not null,
          completed_at text
        );
CREATE TABLE approval_requests (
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
        );
CREATE TABLE guard_supply_chain_bundle_cache (
        workspace_id text primary key,
        bundle_version text not null,
        key_id text not null,
        tier text not null,
        policy_hash text not null,
        feed_snapshot_hash text not null,
        scoring_version text not null,
        payload_hash text not null,
        response_json text not null,
        cached_at text not null
    );
CREATE TABLE guard_supply_chain_eval_cache (
        workspace_id text not null,
        package_intent_hash text not null,
        feed_snapshot_hash text not null,
        policy_hash text not null,
        scoring_version text not null,
        bundle_version text not null,
        decision_json text not null,
        updated_at text not null,
        primary key (
            workspace_id,
            package_intent_hash,
            feed_snapshot_hash,
            policy_hash,
            scoring_version,
            bundle_version
        )
    );
CREATE TABLE guard_threat_intel_bundles (
        bundle_id     text primary key,
        version       integer not null,
        source        text not null,
        generated_at  real not null,
        expires_at    real not null,
        signature     text not null,
        advisories_json text not null default '[]',
        cached_at     real not null
    );
CREATE TABLE guard_threat_intel_matches (
        match_id        text primary key,
        bundle_id       text not null,
        advisory_id     text not null,
        artifact_id     text not null,
        harness         text not null default '',
        workspace       text not null default '',
        severity        text not null default 'info',
        matched_at      real not null,
        target_json     text not null default '{}'
    );
CREATE TABLE native_hook_decision_receipts (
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
    );
CREATE TABLE native_prompt_decision_receipts (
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
    );
CREATE TABLE guard_continuation_claims (
          request_id text not null,
          offer_hash text not null,
          action text not null,
          state text not null,
          claimed_at text not null,
          lease_expires_at text,
          claim_id text,
          evidence_id text,
          primary key (request_id, offer_hash, action)
        );
CREATE TABLE guard_continuation_effects (
          effect_key text primary key,
          request_id text not null,
          evidence_id text not null,
          event_name text not null,
          created_at text not null
        );
CREATE TABLE command_activity (
          activity_id text primary key,
          occurred_at text not null,
          harness text not null,
          hook_phase text not null,
          execution_status text not null,
          proof_level text not null,
          policy_action text,
          decision_reason_code text,
          controlling_rule_id text,
          parse_confidence text,
          uncertainty_class text,
          match_count integer not null check (match_count >= 0),
          prompted integer not null check (prompted in (0, 1)),
          approval_reuse_status text not null,
          receipt_link_status text not null,
          receipt_id text,
          evaluation_latency_bucket text not null,
          persistence_latency_bucket text not null,
          schema_version text not null
        );
