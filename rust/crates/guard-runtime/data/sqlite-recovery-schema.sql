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
CREATE TABLE command_activity_matches (
          activity_id text not null references command_activity(activity_id) on delete cascade,
          ordinal integer not null check (ordinal >= 0),
          extension_id text not null,
          extension_version text not null,
          rule_id text not null,
          rule_version text not null,
          match_class text not null,
          severity text not null,
          default_floor text not null,
          safe_variant_id text,
          schema_version text not null,
          primary key (activity_id, ordinal),
          unique (activity_id, rule_id)
        );
CREATE TABLE command_activity_match_effects (
          activity_id text not null,
          ordinal integer not null,
          effect_class text not null,
          primary key (activity_id, ordinal, effect_class),
          foreign key (activity_id, ordinal)
            references command_activity_matches(activity_id, ordinal) on delete cascade
        );
CREATE TABLE command_activity_correlations (
          activity_id text not null references command_activity(activity_id) on delete cascade,
          kind text not null,
          harness text not null,
          key_id text not null,
          digest text not null,
          primary key (activity_id, kind)
        );
CREATE TABLE command_activity_daily_totals (
          day text primary key,
          total integer not null default 0 check (total >= 0)
        );
CREATE TABLE command_activity_daily_rollups (
          day text not null,
          dimension text not null,
          dimension_value text not null,
          count integer not null default 0 check (count >= 0),
          primary key (day, dimension, dimension_value)
        );
CREATE TABLE command_activity_health (
  singleton integer primary key check (singleton = 1),
  dropped_event_count integer not null check (dropped_event_count between 0 and 9223372036854775807),
  persistence_error_count integer not null check (persistence_error_count between 0 and 9223372036854775807),
  last_error_code text check (last_error_code is null or length(last_error_code) between 1 and 64),
  last_error_at text,
  schema_version text not null
);
CREATE TABLE command_activity_health_active (
  singleton integer primary key check (singleton = 1),
  command_error_active integer not null check (command_error_active in (0, 1)),
  shadow_error_active integer not null check (shadow_error_active in (0, 1)),
  maintenance_error_active integer not null check (maintenance_error_active in (0, 1)),
  foreign key (singleton) references command_activity_health(singleton) on delete cascade
);
CREATE TABLE command_activity_rollup_membership (
          activity_id text primary key,
          day text not null,
          occurred_at text not null,
          rolled_at text not null,
          detail_present integer not null default 1 check (detail_present in (0, 1))
        );
CREATE TABLE command_activity_rollup_pending (
          activity_id text primary key,
          occurred_at text not null
        );
CREATE TABLE command_activity_maintenance (
          singleton integer primary key check (singleton = 1),
          last_completed_day text,
          last_run_at text,
          detail_compaction_started_at text,
          rollup_backfill_cursor_occurred_at text,
          rollup_backfill_cursor_activity_id text,
          rollup_backfill_complete integer not null default 0 check (rollup_backfill_complete in (0, 1)),
          last_backfilled_rows integer not null default 0 check (last_backfilled_rows >= 0),
          last_detail_rows_deleted integer not null default 0 check (last_detail_rows_deleted >= 0),
          last_correlation_rows_deleted integer not null default 0 check (last_correlation_rows_deleted >= 0),
          last_aggregate_rows_deleted integer not null default 0 check (last_aggregate_rows_deleted >= 0),
          schema_version text not null
        );
CREATE TABLE command_activity_feedback (
          activity_id text primary key references command_activity(activity_id) on delete cascade,
          label text not null check (
            label in ('should_not_have_interrupted', 'expected_guard_to_stop_this')
          ),
          created_at text not null,
          updated_at text not null,
          schema_version text not null
        );
CREATE TABLE command_activity_invalidations (
          sequence integer primary key autoincrement,
          activity_id text not null
        );
CREATE TABLE command_activity_invocation (
          activity_id text primary key references command_activity(activity_id) on delete cascade,
          invocation_preview text not null check (
            length(invocation_preview) between 1 and 4096
          )
        );
CREATE TABLE guard_evidence (
      evidence_id     text not null primary key,
      action_id       text not null default '',
      request_id      text not null default '',
      harness         text not null default '',
      workspace       text not null default '',
      signal_id       text not null default '',
      category        text not null default '',
      severity        text not null default '',
      confidence      real not null default 0.0,
      summary         text not null default '',
      details_json    text not null default '{}',
      action_identity text,
      created_at      text not null
    );
CREATE TABLE extension_control_schema_migration (
            singleton integer primary key check (singleton = 1),
            version integer not null,
            checksum text not null
        );
CREATE TABLE extension_control_authority_snapshot (
            singleton integer primary key check (singleton = 1),
            revision integer not null check (revision >= 0),
            catalog_digest text not null,
            layers_json text not null,
            previous_digest text,
            snapshot_json text not null,
            snapshot_digest text not null,
            snapshot_mac text not null,
            committed_at text not null
        );
CREATE TABLE extension_control_catalog_manifest (
            catalog_digest text primary key,
            manifest_json text not null,
            record_json text not null,
            record_digest text not null,
            record_mac text not null,
            recorded_at text not null
        );
CREATE TABLE extension_control_authority_recovery_archive (
            archive_id text primary key,
            reason text not null,
            archived_at text not null,
            previous_revision integer,
            previous_catalog_digest text,
            snapshot_row_json text,
            transition_rows_json text not null,
            proof_rows_json text not null
        );
CREATE TABLE extension_control_authority_transition (
            revision integer primary key check (revision > 0),
            previous_revision integer not null check (previous_revision >= 0),
            phase text not null check (phase in ('prepared', 'anchored', 'committed')),
            actor_id_hash text not null,
            idempotency_key_hash text not null unique,
            nonce_hash text not null unique,
            catalog_digest text not null,
            layers_json text not null,
            snapshot_json text not null,
            snapshot_digest text not null,
            snapshot_mac text not null,
            transition_json text not null,
            transition_digest text not null,
            transition_mac text not null,
            created_at text not null,
            committed_at text
        );
CREATE TABLE extension_control_authority_proof (
            proof_id_hash text primary key,
            mutation_digest text not null,
            transition_revision integer not null check (transition_revision > 0),
            reserved_at text not null,
            consumed_at text
        );
CREATE TABLE extension_control_authority_epoch (
    singleton integer primary key check (singleton = 1),
    epoch integer not null
);
CREATE TABLE local_cli_schema_migration (
            singleton integer primary key check (singleton = 1),
            version integer not null,
            checksum text not null
        );
CREATE TABLE local_cli_observation (
            cli_id text primary key,
            identity_hash text not null,
            kind text not null check (kind in ('executable', 'script')),
            name text not null,
            interpreter_name text,
            example_label text not null,
            observed_count integer not null check (observed_count >= 1),
            last_seen_at text not null,
            source_path text,
            help_status text,
            surface text not null default 'cli' check (surface in ('cli', 'mcp', 'package-scripts')),
            server_identity_hash text,
            server_command text,
            server_args_hash text,
            source_label text,
            remote_origin text,
            declared_sources_json text
        , first_blocked_cause text, last_trigger_summary text, last_why_now text, last_harness text, last_workspace_label text, last_context_at text);
CREATE TABLE local_cli_grant (
            cli_id text primary key,
            identity_hash text not null,
            state text not null check (state in ('allowed', 'blocked')),
            revision integer not null check (revision >= 1),
            updated_at text not null
        );
CREATE TABLE local_cli_authority (
            singleton integer primary key check (singleton = 1),
            revision integer not null check (revision >= 0)
        );
CREATE TABLE local_cli_command (
            cli_id text not null,
            command_id text not null,
            name text not null,
            usage text not null,
            description text not null,
            parent_id text,
            sort_index integer not null check (sort_index >= 0),
            primary key (cli_id, command_id)
        );
CREATE TABLE local_cli_command_grant (
            cli_id text not null,
            command_id text not null,
            state text not null check (state in ('inherit', 'allow', 'review', 'block')),
            primary key (cli_id, command_id)
        );
CREATE TABLE local_mcp_tool_authority (
            cli_id text not null, identity_hash text not null, tool_name text not null,
            catalog_revision integer not null, authority_hash text not null,
            primary key (cli_id, identity_hash, tool_name)
        );
CREATE TABLE local_mcp_workflow_proposal (
            cli_id text not null, identity_hash text not null, proposal_id text not null,
            proposal_json text not null, seen_at text not null,
            primary key (cli_id, identity_hash, proposal_id)
        );
CREATE TABLE local_mcp_catalog (
            cli_id text primary key,
            identity_hash text not null,
            catalog_json text not null,
            revision integer not null check (revision >= 1),
            updated_at text not null,
            last_complete_at text
        );
CREATE TABLE local_mcp_provider_grant (
            cli_id text not null,
            identity_hash text not null,
            tool_slug text not null,
            state text not null check (state in ('review', 'block')),
            updated_at text not null,
            primary key (cli_id, identity_hash, tool_slug)
        );
CREATE TABLE local_mcp_provider_authority (
            cli_id text not null, identity_hash text not null, digest text not null,
            primary key (cli_id, identity_hash)
        );
CREATE TABLE local_mcp_provider_action (
            cli_id text not null,
            identity_hash text not null,
            provider text not null check (provider = 'composio'),
            tool_slug text not null,
            toolkit text not null,
            description text not null,
            input_schema_json text not null,
            authority_hash text not null,
            full_schema integer not null check (full_schema in (0, 1)),
            source_tool text not null,
            revision integer not null check (revision >= 1),
            updated_at text not null,
            primary key (cli_id, identity_hash, provider, tool_slug)
        );
CREATE TABLE local_cli_grant_capability (
            cli_id text not null,
            capability text not null
                check (capability in ('loopback-network', 'state-dir-read', 'state-dir-write')),
            state text not null check (state in ('on', 'off')),
            revision integer not null check (revision >= 1),
            updated_at text not null,
            primary key (cli_id, capability)
        );
CREATE TABLE guard_bash_operations (
    operation_id TEXT PRIMARY KEY NOT NULL,
    payload TEXT NOT NULL CHECK(length(payload)<=16384),
    integrity TEXT NOT NULL CHECK(length(integrity)<=4096)
);
CREATE TABLE guard_bash_reviews (
    operation_id TEXT PRIMARY KEY NOT NULL,
    payload TEXT NOT NULL CHECK(length(payload)<=16384),
    integrity TEXT NOT NULL CHECK(length(integrity)<=4096)
);
CREATE TABLE guard_bash_invocations (
    base_id TEXT PRIMARY KEY NOT NULL,
    payload TEXT NOT NULL,
    integrity TEXT NOT NULL
);
CREATE TABLE workspace_assessment_state (
        codebase_key TEXT NOT NULL CHECK (length(codebase_key) = 64),
        worktree_key TEXT NOT NULL CHECK (length(worktree_key) = 64),
        private_root TEXT NOT NULL CHECK (length(private_root) <= 4096),
        observed_stat_digest TEXT CHECK (observed_stat_digest IS NULL OR length(observed_stat_digest) = 64),
        observed_feed_digest TEXT CHECK (observed_feed_digest IS NULL OR length(observed_feed_digest) = 64),
        dirty_generation INTEGER NOT NULL DEFAULT 0 CHECK (dirty_generation >= 0),
        last_completed_generation INTEGER NOT NULL DEFAULT 0,
        last_scan_at_ms INTEGER,
        paused INTEGER NOT NULL DEFAULT 0 CHECK (paused IN (0, 1)),
        admitted_at_ms INTEGER NOT NULL CHECK (admitted_at_ms >= 0),
        PRIMARY KEY (codebase_key, worktree_key),
        CHECK (last_completed_generation >= 0 AND last_completed_generation <= dirty_generation)
    );
CREATE TABLE workspace_assessment_install_admissions (
        codebase_key TEXT NOT NULL,
        worktree_key TEXT NOT NULL,
        PRIMARY KEY (codebase_key, worktree_key),
        FOREIGN KEY (codebase_key, worktree_key)
            REFERENCES workspace_assessment_state(codebase_key, worktree_key) ON DELETE CASCADE
    );
CREATE TABLE workspace_assessment_ended_admissions (
        codebase_key TEXT NOT NULL,
        worktree_key TEXT NOT NULL,
        ended_at_ms INTEGER NOT NULL CHECK (ended_at_ms >= 0),
        PRIMARY KEY (codebase_key, worktree_key),
        FOREIGN KEY (codebase_key, worktree_key)
            REFERENCES workspace_assessment_state(codebase_key, worktree_key) ON DELETE CASCADE
    );
CREATE TABLE workspace_assessment_runs (
        run_id TEXT NOT NULL PRIMARY KEY CHECK (length(run_id) <= 64),
        codebase_key TEXT NOT NULL,
        worktree_key TEXT NOT NULL,
        snapshot_digest TEXT CHECK (snapshot_digest IS NULL OR length(snapshot_digest) = 64),
        input_manifest_digest TEXT CHECK (input_manifest_digest IS NULL OR length(input_manifest_digest) = 64),
        detector_set_digest TEXT NOT NULL CHECK (length(detector_set_digest) = 64),
        feed_context_digest TEXT CHECK (feed_context_digest IS NULL OR length(feed_context_digest) = 64),
        kind TEXT NOT NULL CHECK (kind IN ('deterministic', 'verification')),
        trigger_kind TEXT NOT NULL CHECK (trigger_kind IN
            ('workspace_open', 'file_change', 'feed_change', 'manual', 'fix_verification')),
        state TEXT NOT NULL CHECK (state IN
            ('queued', 'running', 'completed', 'partial', 'failed', 'canceled', 'superseded')),
        dirty_generation INTEGER NOT NULL CHECK (dirty_generation >= 0),
        lease_generation INTEGER NOT NULL DEFAULT 0 CHECK (lease_generation >= 0),
        lease_owner TEXT,
        lease_until_ms INTEGER,
        coverage_json TEXT NOT NULL DEFAULT '{}'
            CHECK (json_valid(coverage_json) AND json_type(coverage_json) = 'object'
                AND length(coverage_json) <= 16384),
        findings_json TEXT NOT NULL DEFAULT '[]'
            CHECK (json_valid(findings_json) AND json_type(findings_json) = 'array'
                AND length(findings_json) <= 262144),
        error_code TEXT CHECK (error_code IS NULL OR length(error_code) <= 128),
        created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
        triggered_at_ms INTEGER NOT NULL CHECK (triggered_at_ms >= created_at_ms),
        started_at_ms INTEGER,
        finished_at_ms INTEGER,
        FOREIGN KEY (codebase_key, worktree_key)
            REFERENCES workspace_assessment_state(codebase_key, worktree_key) ON DELETE CASCADE,
        CHECK (state NOT IN ('completed', 'partial', 'superseded') OR snapshot_digest IS NOT NULL),
        CHECK (state != 'running' OR (lease_owner IS NOT NULL AND lease_until_ms IS NOT NULL)),
        CHECK (state NOT IN ('completed', 'partial', 'failed', 'canceled', 'superseded')
            OR finished_at_ms IS NOT NULL),
        CHECK (finished_at_ms IS NULL OR finished_at_ms >= created_at_ms)
    );
CREATE TABLE workspace_fix_proposals (
        proposal_id TEXT NOT NULL PRIMARY KEY CHECK (length(proposal_id) <= 64),
        codebase_key TEXT NOT NULL,
        worktree_key TEXT NOT NULL,
        finding_id TEXT NOT NULL CHECK (length(finding_id) = 32),
        ecosystem TEXT NOT NULL CHECK (length(ecosystem) BETWEEN 1 AND 64),
        package_name TEXT NOT NULL CHECK (length(package_name) BETWEEN 1 AND 256),
        fix_version TEXT NOT NULL CHECK (length(fix_version) BETWEEN 1 AND 128),
        advisory_ids_json TEXT NOT NULL CHECK (
            json_valid(advisory_ids_json) AND json_type(advisory_ids_json) = 'array'
            AND length(advisory_ids_json) <= 16384
        ),
        rule_ids_json TEXT NOT NULL CHECK (
            json_valid(rule_ids_json) AND json_type(rule_ids_json) = 'array' AND length(rule_ids_json) <= 16384
        ),
        source_run_id TEXT NOT NULL CHECK (length(source_run_id) <= 64),
        snapshot_digest TEXT NOT NULL CHECK (length(snapshot_digest) = 64),
        manifest_path TEXT NOT NULL CHECK (length(manifest_path) <= 1024),
        base_sha256 TEXT NOT NULL CHECK (length(base_sha256) = 64),
        new_sha256 TEXT NOT NULL CHECK (length(new_sha256) = 64),
        edits_json TEXT NOT NULL
            CHECK (json_valid(edits_json) AND json_type(edits_json) = 'array' AND length(edits_json) <= 16384),
        diff_text TEXT NOT NULL CHECK (length(diff_text) <= 65536),
        state TEXT NOT NULL CHECK (state IN
            ('prepared', 'applied', 'stale', 'rejected', 'verified_fixed', 'still_present')),
        created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
        updated_at_ms INTEGER NOT NULL CHECK (updated_at_ms >= created_at_ms),
        applied_at_ms INTEGER,
        verified_at_ms INTEGER,
        verification_run_id TEXT CHECK (verification_run_id IS NULL OR length(verification_run_id) <= 64),
        FOREIGN KEY (codebase_key, worktree_key)
            REFERENCES workspace_assessment_state(codebase_key, worktree_key) ON DELETE CASCADE,
        CHECK (state NOT IN ('applied', 'verified_fixed', 'still_present') OR applied_at_ms IS NOT NULL)
    );
CREATE TABLE guard_workflow_capabilities (
      capability_id text primary key,
      approval_provenance_id text not null,
      nonce text not null unique,
      signed_claim_json text not null,
      key_id text not null,
      issued_at text not null,
      not_before text not null,
      expires_at text not null,
      max_uses integer not null check (max_uses between 1 and 50),
      used_count integer not null default 0 check (used_count between 0 and max_uses),
      revoked_at text,
      revocation_code text,
      check ((revoked_at is null and revocation_code is null) or
             (revoked_at is not null and revocation_code is not null))
    ) strict;
CREATE TABLE guard_workflow_capability_authority_state (
      capability_id text primary key,
      signed_state_json text not null,
      key_id text not null,
      revision integer not null check (revision >= 0),
      use_high_water integer not null check (use_high_water >= 0),
      observed_at text not null,
      revocation_id text
    ) strict;
CREATE TABLE guard_workflow_capability_revocations (
      revocation_id text primary key,
      capability_id text not null unique,
      signed_revocation_json text not null,
      key_id text not null,
      revoked_at text not null
    ) strict;
CREATE TABLE guard_workflow_capability_receipts (
      receipt_id text primary key,
      capability_id text not null references guard_workflow_capabilities(capability_id),
      task_id text not null,
      invocation_id text not null unique,
      approval_provenance_id text not null,
      signed_receipt_json text not null,
      claimed_at text not null,
      use_number integer not null check (use_number >= 1),
      event_id integer not null references guard_events(event_id),
      unique (capability_id, use_number)
    ) strict;
CREATE TABLE guard_workflow_capability_authority_transitions (
      sequence integer primary key,
      capability_id text not null references guard_workflow_capabilities(capability_id),
      revision integer not null check (revision >= 0),
      transition_kind text not null,
      previous_transition_sha256 text not null,
      signed_transition_json text not null,
      key_id text not null,
      event_id integer not null unique references guard_events(event_id),
      unique (capability_id, revision)
    ) strict;
CREATE TABLE command_activity_shadow_evaluations (
      activity_id text primary key references command_activity(activity_id) on delete cascade,
      occurred_at text not null,
      authoritative_action text not null check (authoritative_action in ('allow', 'warn', 'review', 'require-reapproval', 'sandbox-required', 'block')),
      current_action text not null check (current_action in ('allow', 'warn', 'review', 'require-reapproval', 'sandbox-required', 'block')),
      current_disposition text not null check (current_disposition in ('silent-verified', 'silent-contained', 'workflow-authorized', 'warn', 'review', 'require-reapproval', 'sandbox-required', 'block')),
      proposed_action text not null check (proposed_action in ('allow', 'warn', 'review', 'require-reapproval', 'sandbox-required', 'block')),
      proposed_disposition text not null check (proposed_disposition in ('silent-verified', 'silent-contained', 'workflow-authorized', 'warn', 'review', 'require-reapproval', 'sandbox-required', 'block')),
      comparison text not null check (comparison in ('lowered', 'unchanged', 'strengthened')),
      proposal_version text not null check (
        length(proposal_version) between 1 and 128
        and proposal_version glob '[a-z]*'
        and proposal_version not glob '*[^a-z0-9.-]*'
      ),
      evaluator_schema_version text not null check (
        evaluator_schema_version in ('1.0.0', '1.1.0')
      ),
      control_generation integer not null check (control_generation = 1),
      sample_basis_points integer not null check (sample_basis_points between 1 and 10000),
      schema_version text not null check (schema_version = 'guard.command-shadow.v1'),
      check (
        (current_action = 'allow' and current_disposition in (
          'silent-verified', 'silent-contained', 'workflow-authorized'
        )) or (current_action != 'allow' and current_disposition = current_action)
      ),
      check (
        (proposed_action = 'allow' and proposed_disposition in (
          'silent-verified', 'silent-contained', 'workflow-authorized'
        )) or (proposed_action != 'allow' and proposed_disposition = proposed_action)
      )
    ) strict;
CREATE TABLE command_activity_shadow_cohorts (
      activity_id text not null references command_activity_shadow_evaluations(activity_id) on delete cascade,
      ordinal integer not null check (ordinal >= 0),
      cohort text not null check (cohort in ('baseline', 'cdx-060-verified-reads', 'cdx-061-contained-checks', 'cdx-062-contained-writes', 'cdx-063-task-capabilities', 'cdx-064-remote-mutation-floors', 'cdx-065-package-provenance-floors', 'cdx-066-critical-block-floors')),
      primary key (activity_id, ordinal),
      unique (activity_id, cohort)
    ) strict;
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
