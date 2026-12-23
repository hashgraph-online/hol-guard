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
