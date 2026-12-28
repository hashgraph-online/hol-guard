//! Independent auxiliary startup schema phases: continuation resume state,
//! evidence storage repair and digest-bound MCP policy request persistence.
//! The complete standalone initializer calls them at their original
//! positions. No claim, transition, signing, evidence read, redaction,
//! credential operation or network action is performed here.

use rusqlite::{Connection, Transaction};

use crate::guard_store_db::{StoreError, StoreResult};

const RESUME_BASE: &str = r#"
        create table if not exists guard_request_resumes (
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
        )
        "#;
const RESUME_ADDITIONS: &[(&str, &str)] = &[
    ("continuation_contract_version", "text"),
    ("continuation_capability", "text"),
    ("continuation_status", "text"),
    ("continuation_reason", "text"),
    ("continuation_evidence_json", "text not null default '[]'"),
    ("continuation_offer_hash", "text"),
    ("continuation_action", "text"),
    ("continuation_completed_at", "text"),
    ("continuation_cancelled_at", "text"),
];
const CLAIMS: &str = r#"
        create table if not exists guard_continuation_claims (
          request_id text not null,
          offer_hash text not null,
          action text not null,
          state text not null,
          claimed_at text not null,
          lease_expires_at text,
          claim_id text,
          evidence_id text,
          primary key (request_id, offer_hash, action)
        )
        "#;
const EFFECTS: &str = r#"
        create table if not exists guard_continuation_effects (
          effect_key text primary key,
          request_id text not null,
          evidence_id text not null,
          event_name text not null,
          created_at text not null
        )
        "#;
const EVIDENCE_BASE: &str = r#"
    create table if not exists guard_evidence (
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
    )
    "#;
const EVIDENCE_INDEXES: &[&str] = &[
    r#"create index if not exists idx_evidence_created on guard_evidence(created_at desc)"#,
    r#"create index if not exists idx_evidence_action on guard_evidence(action_id)"#,
    r#"create index if not exists idx_evidence_harness_workspace on guard_evidence(harness, workspace)"#,
    r#"create index if not exists idx_evidence_request_created on guard_evidence(request_id, created_at desc)"#,
    r#"create index if not exists idx_evidence_identity_created on guard_evidence(action_identity, created_at desc)"#,
    r#"create index if not exists idx_evidence_harness_created on guard_evidence(harness, created_at desc)"#,
    r#"create index if not exists idx_evidence_category_severity_created on guard_evidence(category, severity, created_at desc)"#,
    r#"create index if not exists idx_evidence_harness_category_severity_created on guard_evidence(harness, category, severity, created_at desc)"#,
];
const MCP_REQUESTS: &str = r#"
create table if not exists mcp_policy_requests (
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
)
"#;
const MCP_INDEXES: &[&str] = &[
    r#"create index if not exists idx_mcp_policy_requests_status on mcp_policy_requests (status)"#,
    r#"create index if not exists idx_mcp_policy_requests_expires on mcp_policy_requests (expires_at)"#,
    r#"create index if not exists idx_mcp_policy_requests_idempotency on mcp_policy_requests (idempotency_key_hash)"#,
];

fn statements(connection: &Connection, values: &[&str]) -> StoreResult<()> {
    for value in values {
        connection.execute(value, [])?;
    }
    Ok(())
}

fn has_column(connection: &Connection, table: &str, name: &str) -> StoreResult<bool> {
    Ok(connection
        .prepare("select 1 from pragma_table_info(?1) where name=?2")?
        .exists([table, name])?)
}

#[cfg(test)]
fn add_column(
    connection: &Connection,
    table: &str,
    name: &str,
    declaration: &str,
) -> StoreResult<()> {
    if !has_column(connection, table, name)? {
        connection.execute(
            &format!("alter table {table} add column {name} {declaration}"),
            [],
        )?;
    }
    Ok(())
}

/// The base resume table belongs in the initial declarations, before the
/// first native receipt/command activity upgrades.
pub(super) fn resume_base(transaction: &Transaction<'_>) -> StoreResult<()> {
    transaction.execute(RESUME_BASE, [])?;
    Ok(())
}

/// After native command receipt binding, before command activity schema.
/// No migration marker historically exists for these additive columns.
/// Existing claims, leases, effect keys and continuation evidence stay intact.
#[cfg(test)]
pub(super) fn resume(transaction: &Transaction<'_>) -> StoreResult<()> {
    for &(name, declaration) in RESUME_ADDITIONS {
        add_column(transaction, "guard_request_resumes", name, declaration)?;
    }
    transaction.execute(CLAIMS, [])?;
    for name in ["lease_expires_at", "claim_id"] {
        add_column(transaction, "guard_continuation_claims", name, "text")?;
    }
    transaction.execute(EFFECTS, [])?;
    Ok(())
}

/// After command activity, before extension authority. The old Python
/// per-path ready cache could be marked before the surrounding transaction
/// committed, and only checked table presence on a repeat. This dedicated
/// transaction deliberately verifies/repairs on every bootstrap, avoiding a
/// stale cache after rollback or missing legacy index. No process-local
/// completion promise or durable migration marker is invented.
#[cfg(test)]
pub(super) fn evidence(transaction: &Transaction<'_>) -> StoreResult<()> {
    transaction.execute(EVIDENCE_BASE, [])?;
    if !has_column(transaction, "guard_evidence", "action_identity")? {
        match transaction.execute(
            "alter table guard_evidence add column action_identity text",
            [],
        ) {
            // Same narrow duplicate-column tolerance as the Python branch.
            // Under the dedicated immediate transaction another writer
            // cannot normally create this column concurrently.
            Err(rusqlite::Error::SqliteFailure(error, Some(message)))
                if error.extended_code & 0xff == rusqlite::ffi::SQLITE_ERROR
                    && message
                        .to_ascii_lowercase()
                        .contains("duplicate column name") => {}
            result => {
                result?;
            }
        }
    }
    statements(transaction, EVIDENCE_INDEXES)
}

fn absent(transaction: &Transaction<'_>, name: &str) -> StoreResult<()> {
    if transaction
        .prepare("select 1 from sqlite_schema where name=? collate nocase")?
        .exists([name])?
    {
        return Err(StoreError::Invalid("staged_auxiliary_schema_not_empty"));
    }
    Ok(())
}

/// The predecessor resume declaration is current and empty in a fresh stage.
/// Legacy additive repair is test-only; do not reinterpret existing rows.
pub(super) fn resume_fresh(transaction: &Transaction<'_>) -> StoreResult<()> {
    if transaction
        .prepare("select 1 from guard_request_resumes limit 1")?
        .exists([])?
    {
        return Err(StoreError::Invalid("staged_auxiliary_schema_not_empty"));
    }
    for &(name, _) in RESUME_ADDITIONS {
        if !has_column(transaction, "guard_request_resumes", name)? {
            return Err(StoreError::Invalid("staged_auxiliary_schema_incomplete"));
        }
    }
    absent(transaction, "guard_continuation_claims")?;
    absent(transaction, "guard_continuation_effects")?;
    transaction.execute(CLAIMS, [])?;
    for name in ["lease_expires_at", "claim_id"] {
        if !has_column(transaction, "guard_continuation_claims", name)? {
            return Err(StoreError::Invalid("staged_auxiliary_schema_incomplete"));
        }
    }
    transaction.execute(EFFECTS, [])?;
    Ok(())
}

/// Fresh evidence uses the exact current declaration; legacy duplicate-column
/// repair remains available only to the historical characterization tests.
pub(super) fn evidence_fresh(transaction: &Transaction<'_>) -> StoreResult<()> {
    absent(transaction, "guard_evidence")?;
    transaction.execute(EVIDENCE_BASE, [])?;
    if !has_column(transaction, "guard_evidence", "action_identity")? {
        return Err(StoreError::Invalid("staged_auxiliary_schema_incomplete"));
    }
    statements(transaction, EVIDENCE_INDEXES)
}

/// After command shadow schema, before marker4. This is schema only: existing
/// pending/terminal plans, digests and timestamps are never read or altered.
/// No raw idempotency key or approval credential is passed to the phase.
pub(super) fn mcp_requests(transaction: &Transaction<'_>) -> StoreResult<()> {
    transaction.execute(MCP_REQUESTS, [])?;
    statements(transaction, MCP_INDEXES)
}

#[cfg(test)]
#[path = "sqlite_store_auxiliary_schema_tests.rs"]
mod tests;
