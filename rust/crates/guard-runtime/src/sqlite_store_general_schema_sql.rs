//! Historical structural declarations, kept in their original execution order.

pub(super) const BEFORE_RECEIPTS: &[&str] = &[
    r#"create table if not exists harness_installations (
  harness text primary key,
  active integer not null,
  workspace text,
  config_path text,
  metadata_json text not null default '{}',
  updated_at text not null
)"#,
    r#"create table if not exists artifact_snapshots (
  artifact_id text not null,
  harness text not null,
  snapshot_json text not null,
  artifact_hash text not null,
  recorded_at text not null,
  primary key (artifact_id, harness)
)"#,
    r#"create table if not exists artifact_hashes (
  artifact_id text not null,
  harness text not null,
  artifact_hash text not null,
  recorded_at text not null
)"#,
    r#"create table if not exists artifact_diffs (
  diff_id integer primary key autoincrement,
  artifact_id text not null,
  harness text not null,
  changed_fields_json text not null,
  previous_hash text,
  current_hash text not null,
  recorded_at text not null
)"#,
    r#"create table if not exists artifact_capabilities (
  artifact_id text not null,
  harness text not null,
  capability_json text not null,
  updated_at text not null,
  primary key (artifact_id, harness)
)"#,
    r#"create table if not exists provenance_cache (
  artifact_hash text primary key,
  payload_json text not null,
  updated_at text not null
)"#,
    r#"create table if not exists artifact_inventory (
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
)"#,
    r#"create table if not exists policy_decisions (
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
)"#,
];

pub(super) const AFTER_RECEIPTS: &[&str] = &[
    r#"create table if not exists publisher_cache (
  publisher_key text primary key,
  payload_json text not null,
  updated_at text not null
)"#,
    r#"create table if not exists sync_state (
  state_key text primary key,
  payload_json text not null,
  updated_at text not null
)"#,
    r#"create table if not exists guard_devices (
  device_key text primary key,
  installation_id text not null,
  device_label text not null,
  created_at text not null,
  updated_at text not null
)"#,
    r#"create table if not exists schema_migrations (
  version integer primary key,
  applied_at text not null
)"#,
    r#"create table if not exists guard_events (
  event_id integer primary key autoincrement,
  event_name text not null,
  payload_json text not null,
  occurred_at text not null
)"#,
    r#"create index if not exists idx_guard_events_recent
on guard_events (occurred_at desc, event_id desc)"#,
    r#"create index if not exists idx_guard_events_name_recent
on guard_events (event_name, occurred_at desc, event_id desc)"#,
    r#"create table if not exists guard_exact_cloud_review_receipts (
  receipt_id text primary key,
  request_id text not null,
  claimed_at text not null
)"#,
    r#"create table if not exists guard_local_once_approvals (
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
)"#,
    r#"create index if not exists idx_guard_local_once_approvals_lookup
on guard_local_once_approvals (claimed_at, harness, artifact_id, artifact_hash, expires_at)"#,
    r#"create index if not exists idx_guard_local_once_reuse_artifact
on guard_local_once_approvals (action, harness, artifact_id, created_at desc, approval_id desc)"#,
    r#"create index if not exists idx_guard_local_once_reuse_hash
on guard_local_once_approvals (action, harness, artifact_hash, created_at desc, approval_id desc)"#,
    r#"create index if not exists idx_guard_local_once_diagnostic_artifact
on guard_local_once_approvals (harness, artifact_id, created_at desc, approval_id desc)
where claimed_at is null and action = 'allow'"#,
    r#"create index if not exists idx_guard_local_once_diagnostic_hash
on guard_local_once_approvals (harness, artifact_hash, created_at desc, approval_id desc)
where claimed_at is null and action = 'allow'"#,
    r#"create table if not exists guard_approval_authority_revision (
  singleton integer primary key check (singleton = 1),
  revision integer not null
)"#,
    r#"insert or ignore into guard_approval_authority_revision (singleton, revision)
values (1, 0)"#,
    r#"create trigger if not exists trg_policy_decisions_authority_insert
after insert on policy_decisions begin
  update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
end"#,
    r#"create trigger if not exists trg_policy_decisions_authority_update
after update on policy_decisions begin
  update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
end"#,
    r#"create trigger if not exists trg_policy_decisions_authority_delete
after delete on policy_decisions begin
  update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
end"#,
    r#"create trigger if not exists trg_local_once_authority_insert
after insert on guard_local_once_approvals begin
  update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
end"#,
    r#"create trigger if not exists trg_local_once_authority_update
after update on guard_local_once_approvals begin
  update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
end"#,
    r#"create trigger if not exists trg_local_once_authority_delete
after delete on guard_local_once_approvals begin
  update guard_approval_authority_revision set revision = revision + 1 where singleton = 1;
end"#,
    r#"create table if not exists guard_cloud_events (
  event_id text primary key,
  idempotency_key text not null unique,
  event_type text not null,
  payload_json text not null,
  occurred_at text not null,
  uploaded_at text
)"#,
    r#"create index if not exists idx_guard_cloud_events_sync
on guard_cloud_events (uploaded_at, occurred_at)"#,
    r#"create table if not exists guard_runtime_state (
  state_key text primary key,
  session_id text not null,
  daemon_host text not null,
  daemon_port integer not null,
  started_at text not null,
  last_heartbeat_at text not null
)"#,
    r#"create table if not exists scanner_cache (
  scanner_name text not null,
  target_id text not null,
  cache_key text not null,
  input_content_hash text not null,
  scanner_version text not null,
  payload_json text not null,
  updated_at text not null,
  primary key (scanner_name, target_id)
)"#,
    r#"create index if not exists idx_scanner_cache_key
on scanner_cache (cache_key)"#,
    r#"create table if not exists managed_installs (
  harness text primary key,
  active integer not null,
  workspace text,
  manifest_json text not null,
  updated_at text not null
)"#,
    r#"create table if not exists guard_sessions (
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
)"#,
    r#"create table if not exists guard_operations (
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
)"#,
    r#"create table if not exists guard_operation_items (
  item_id text primary key,
  operation_id text not null,
  item_type text not null,
  lifecycle text not null,
  payload_json text not null default '{}',
  created_at text not null
)"#,
    r#"create table if not exists guard_client_attachments (
  client_id text primary key,
  surface text not null,
  session_id text,
  metadata_json text not null default '{}',
  lease_id text not null default '',
  lease_expires_at text,
  attached_at text not null,
  last_seen_at text not null
)"#,
    r#"create table if not exists guard_surface_opens (
  surface text not null,
  open_key text not null,
  opened_at text not null,
  primary key (surface, open_key)
)"#,
    r#"create table if not exists guard_request_read_state (
  request_id text primary key,
  read_at text not null
)"#,
    r#"create index if not exists idx_guard_request_read_state_read_at
on guard_request_read_state (read_at desc)"#,
];

pub(super) const POLICY_INDEXES: &[&str] = &[
    r#"create index if not exists idx_policy_decisions_reuse_artifact
on policy_decisions (action, harness, artifact_id, updated_at desc, decision_id desc)"#,
    r#"create index if not exists idx_policy_decisions_reuse_hash
on policy_decisions (action, harness, artifact_hash, updated_at desc, decision_id desc)"#,
    r#"create index if not exists idx_policy_decisions_reuse_publisher
on policy_decisions (action, harness, publisher, updated_at desc, decision_id desc)"#,
    r#"create index if not exists idx_policy_decisions_lookup_artifact
on policy_decisions (artifact_id, harness, artifact_hash, updated_at desc, decision_id desc)
where scope = 'artifact'"#,
    r#"create index if not exists idx_policy_decisions_lookup_workspace
on policy_decisions (workspace, harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
where scope = 'workspace'"#,
    r#"create index if not exists idx_policy_decisions_lookup_publisher
on policy_decisions (publisher, harness, artifact_hash, updated_at desc, decision_id desc)
where scope = 'publisher'"#,
    r#"create index if not exists idx_policy_decisions_lookup_publisher_legacy
on policy_decisions (publisher, harness, artifact_hash, updated_at desc, decision_id desc)
where scope = 'publisher' and artifact_hash is not null
  and artifact_hash not like 'guard-approval-context:v1:%'"#,
    r#"create index if not exists idx_policy_decisions_lookup_harness
on policy_decisions (harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
where scope = 'harness'"#,
    r#"create index if not exists idx_policy_decisions_lookup_harness_legacy
on policy_decisions (harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
where scope = 'harness' and artifact_hash is not null
  and artifact_hash not like 'guard-approval-context:v1:%'"#,
    r#"create index if not exists idx_policy_decisions_lookup_global
on policy_decisions (harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
where scope = 'global'"#,
    r#"create index if not exists idx_policy_decisions_lookup_global_legacy
on policy_decisions (harness, artifact_id, artifact_hash, updated_at desc, decision_id desc)
where scope = 'global' and artifact_hash is not null
  and artifact_hash not like 'guard-approval-context:v1:%'"#,
    r#"create index if not exists idx_policy_decisions_diagnostic_harness_broad
on policy_decisions (harness, updated_at desc, decision_id desc)
where scope = 'harness' and action = 'allow' and artifact_id is null"#,
    r#"create index if not exists idx_policy_decisions_diagnostic_global_broad
on policy_decisions (harness, updated_at desc, decision_id desc)
where scope = 'global' and action = 'allow' and artifact_id is null"#,
    r#"create index if not exists idx_policy_decisions_diagnostic_publisher
on policy_decisions (harness, publisher, updated_at desc, decision_id desc)
where scope = 'publisher' and action = 'allow'"#,
];

pub(super) const CONNECT: &[&str] = &[
    r#"create table if not exists guard_connect_states (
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
)"#,
    r#"create table if not exists guard_connect_requests (
  request_id text primary key,
  sync_url text not null,
  allowed_origin text not null,
  pairing_secret_hash text not null,
  status text not null,
  created_at text not null,
  expires_at text not null,
  completed_at text
)"#,
    r#"create table if not exists guard_connect_states (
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
)"#,
];

pub(super) const CACHE: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS guard_supply_chain_bundle_cache (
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
)"#,
    r#"CREATE TABLE IF NOT EXISTS guard_supply_chain_eval_cache (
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
)"#,
    r#"CREATE TABLE IF NOT EXISTS guard_threat_intel_bundles (
bundle_id     text primary key,
version       integer not null,
source        text not null,
generated_at  real not null,
expires_at    real not null,
signature     text not null,
advisories_json text not null default '[]',
cached_at     real not null
)"#,
];

pub(super) const CACHE_INDEXES: &[&str] = &[
    r#"CREATE INDEX IF NOT EXISTS idx_supply_chain_bundle_cached_at ON guard_supply_chain_bundle_cache(cached_at)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_supply_chain_eval_bundle_version ON guard_supply_chain_eval_cache(bundle_version)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_supply_chain_eval_updated_at ON guard_supply_chain_eval_cache(updated_at)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_ti_bundle_version ON guard_threat_intel_bundles(version DESC)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_ti_bundle_expires ON guard_threat_intel_bundles(expires_at)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_ti_match_bundle ON guard_threat_intel_matches(bundle_id)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_ti_match_artifact ON guard_threat_intel_matches(artifact_id)"#,
    r#"CREATE INDEX IF NOT EXISTS idx_ti_match_severity ON guard_threat_intel_matches(severity, matched_at DESC)"#,
];

pub(super) const THREAT_MATCHES: &str = r#"CREATE TABLE IF NOT EXISTS guard_threat_intel_matches (
match_id        text primary key,
bundle_id       text not null,
advisory_id     text not null,
artifact_id     text not null,
harness         text not null default '',
workspace       text not null default '',
severity        text not null default 'info',
matched_at      real not null,
target_json     text not null default '{}'
)"#;
