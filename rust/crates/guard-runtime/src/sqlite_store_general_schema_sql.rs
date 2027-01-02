//! Historical structural declarations, kept in their original execution order.

use crate::sqlite_schema_literals as shared;

pub(super) const BEFORE_RECEIPTS: &[&str] = &[
    shared::GENERAL_BEFORE_RECEIPTS_0,
    shared::GENERAL_BEFORE_RECEIPTS_1,
    shared::GENERAL_BEFORE_RECEIPTS_2,
    shared::GENERAL_BEFORE_RECEIPTS_3,
    shared::GENERAL_BEFORE_RECEIPTS_4,
    shared::GENERAL_BEFORE_RECEIPTS_5,
    shared::GENERAL_BEFORE_RECEIPTS_6,
    shared::GENERAL_BEFORE_RECEIPTS_7,
];

pub(super) const AFTER_RECEIPTS: &[&str] = &[
    shared::GENERAL_AFTER_RECEIPTS_0,
    shared::GENERAL_AFTER_RECEIPTS_1,
    shared::GENERAL_AFTER_RECEIPTS_2,
    shared::GENERAL_AFTER_RECEIPTS_3,
    shared::GENERAL_AFTER_RECEIPTS_4,
    shared::GENERAL_AFTER_RECEIPTS_5,
    shared::GENERAL_AFTER_RECEIPTS_6,
    shared::GENERAL_AFTER_RECEIPTS_7,
    shared::GENERAL_AFTER_RECEIPTS_8,
    shared::GENERAL_AFTER_RECEIPTS_9,
    shared::GENERAL_AFTER_RECEIPTS_10,
    shared::GENERAL_AFTER_RECEIPTS_11,
    shared::GENERAL_AFTER_RECEIPTS_12,
    shared::GENERAL_AFTER_RECEIPTS_13,
    shared::GENERAL_AFTER_RECEIPTS_14,
    r#"insert or ignore into guard_approval_authority_revision (singleton, revision)
values (1, 0)"#,
    shared::GENERAL_AFTER_RECEIPTS_16,
    shared::GENERAL_AFTER_RECEIPTS_17,
    shared::GENERAL_AFTER_RECEIPTS_18,
    shared::GENERAL_AFTER_RECEIPTS_19,
    shared::GENERAL_AFTER_RECEIPTS_20,
    shared::GENERAL_AFTER_RECEIPTS_21,
    shared::GENERAL_AFTER_RECEIPTS_22,
    shared::GENERAL_AFTER_RECEIPTS_23,
    shared::GENERAL_AFTER_RECEIPTS_24,
    shared::GENERAL_AFTER_RECEIPTS_25,
    shared::GENERAL_AFTER_RECEIPTS_26,
    shared::GENERAL_AFTER_RECEIPTS_27,
    shared::GENERAL_AFTER_RECEIPTS_28,
    shared::GENERAL_AFTER_RECEIPTS_29,
    shared::GENERAL_AFTER_RECEIPTS_30,
    shared::GENERAL_AFTER_RECEIPTS_31,
    shared::GENERAL_AFTER_RECEIPTS_32,
    shared::GENERAL_AFTER_RECEIPTS_33,
    shared::GENERAL_AFTER_RECEIPTS_34,
];

pub(super) const POLICY_INDEXES: &[&str] = &[
    shared::GENERAL_POLICY_INDEXES_0,
    shared::GENERAL_POLICY_INDEXES_1,
    shared::GENERAL_POLICY_INDEXES_2,
    shared::GENERAL_POLICY_INDEXES_3,
    shared::GENERAL_POLICY_INDEXES_4,
    shared::GENERAL_POLICY_INDEXES_5,
    shared::GENERAL_POLICY_INDEXES_6,
    shared::GENERAL_POLICY_INDEXES_7,
    shared::GENERAL_POLICY_INDEXES_8,
    shared::GENERAL_POLICY_INDEXES_9,
    shared::GENERAL_POLICY_INDEXES_10,
    shared::GENERAL_POLICY_INDEXES_11,
    shared::GENERAL_POLICY_INDEXES_12,
    shared::GENERAL_POLICY_INDEXES_13,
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
