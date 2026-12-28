//! Late standalone storage maintenance/index migration phases.
//!
//! These run in the same dedicated schema transaction after approval,
//! receipt, evidence, outbox and policy schema upgrades. No data retention,
//! file pruning, credential access or independent runtime is performed here.

use rusqlite::{Connection, Transaction};

const MAINTENANCE: &[&str] = &[
    r#"
        create table if not exists guard_storage_maintenance (
          singleton integer primary key check (singleton = 1),
          archived_receipts integer not null default 0,
          last_run_at text,
          last_receipts_archived integer not null default 0,
          last_guard_events_deleted integer not null default 0,
          last_cloud_events_deleted integer not null default 0,
          last_pages_reclaimed integer not null default 0
        )
        "#,
    r#"
        insert or ignore into guard_storage_maintenance (singleton)
        values (1)
        "#,
];
const HOT_PATH: &[&str] = &[
    r#"create index if not exists idx_policy_decisions_artifact_harness on policy_decisions (harness, artifact_id) where scope = 'artifact'"#,
    r#"create index if not exists idx_policy_decisions_source on policy_decisions (source)"#,
    r#"create index if not exists idx_guard_review_outbox_request_sequences_binding on guard_review_outbox_request_sequences (oauth_source, oauth_subject_hash, workspace_id, machine_id, machine_installation_id, local_request_id)"#,
];
const RETIRED: &[&str] = &[
    r#"idx_guard_review_outbox_request"#,
    r#"idx_receipts_harness_artifact"#,
    r#"idx_evidence_request"#,
    r#"idx_evidence_identity"#,
    r#"idx_evidence_category_severity"#,
];
const OUTBOX_APPROVAL: &[&str] = &[
    r#"create index if not exists idx_guard_review_outbox_unacked_ready on guard_review_outbox_events (oauth_source, oauth_subject_hash, workspace_id, machine_id, machine_installation_id, stream_sequence, next_attempt_at, occurred_at, attempt_count, last_error, binding_status, acknowledged_at) where binding_status = 'ready' and acknowledged_at is null"#,
    r#"create index if not exists idx_guard_review_outbox_ready_sequence on guard_review_outbox_events (oauth_source, oauth_subject_hash, workspace_id, machine_id, machine_installation_id, stream_sequence) where binding_status = 'ready'"#,
    r#"create index if not exists idx_guard_review_outbox_quarantined_diag on guard_review_outbox_events (binding_status, quarantine_reason, oauth_source, workspace_id, stream_sequence) where binding_status = 'quarantined'"#,
    r#"create index if not exists idx_approval_created on approval_requests (created_at desc)"#,
    r#"create index if not exists idx_approval_last_seen on approval_requests (last_seen_at desc, request_id desc)"#,
];

fn statements(connection: &Connection, values: &[&str]) -> rusqlite::Result<()> {
    for statement in values {
        connection.execute(statement, [])?;
    }
    Ok(())
}

fn applied(connection: &Connection, version: i64) -> rusqlite::Result<bool> {
    connection
        .prepare("select 1 from schema_migrations where version = ?")?
        .exists([version])
}

fn record(connection: &Connection, version: i64, now: &str) -> rusqlite::Result<()> {
    connection.execute(
        "insert or ignore into schema_migrations (version, applied_at) values (?, ?)",
        rusqlite::params![version, now],
    )?;
    Ok(())
}

/// Python executes a PRAGMA even when it yields a result row (e.g.
/// analysis_limit), then discards the cursor. Do not treat that as an error.
#[cfg(test)]
fn pragma(connection: &Connection, sql: &str) -> rusqlite::Result<()> {
    let mut statement = connection.prepare(sql)?;
    let mut rows = statement.query([])?;
    let _ = rows.next()?;
    Ok(())
}

/// Match CPython sqlite3.OperationalError for the existing optional
/// statistics refresh only. Corruption, constraint errors, type errors and
/// all other unexpected failures must still abort the transaction.
#[cfg(test)]
fn operational(error: &rusqlite::Error) -> bool {
    use rusqlite::ffi;
    let rusqlite::Error::SqliteFailure(error, _) = error else {
        return false;
    };
    matches!(
        error.extended_code & 0xff,
        ffi::SQLITE_ERROR
            | ffi::SQLITE_PERM
            | ffi::SQLITE_ABORT
            | ffi::SQLITE_BUSY
            | ffi::SQLITE_LOCKED
            | ffi::SQLITE_READONLY
            | ffi::SQLITE_INTERRUPT
            | ffi::SQLITE_IOERR
            | ffi::SQLITE_FULL
            | ffi::SQLITE_CANTOPEN
            | ffi::SQLITE_PROTOCOL
            | ffi::SQLITE_EMPTY
            | ffi::SQLITE_SCHEMA
    )
}

#[cfg(test)]
fn suppress_operational(result: rusqlite::Result<()>) -> rusqlite::Result<()> {
    match result {
        Err(error) if operational(&error) => Ok(()),
        other => other,
    }
}

/// Historical try/except/finally order, including reset after any outcome.
#[cfg(test)]
fn refresh_with(mut run: impl FnMut(&str) -> rusqlite::Result<()>) -> rusqlite::Result<()> {
    let result = run("pragma analysis_limit = 400").and_then(|()| run("pragma optimize(0x10002)"));
    let result = match result {
        Err(error) if operational(&error) => suppress_operational(run("pragma optimize")),
        other => other,
    };
    suppress_operational(run("pragma analysis_limit = 0"))?;
    result
}

#[cfg(test)]
fn refresh_planner_stats(connection: &Connection) -> rusqlite::Result<()> {
    refresh_with(|sql| pragma(connection, sql))
}

/// Original late initializer order: seed storage-maintenance row and record
/// markers 20/21 even on repeats (insert-or-ignore preserves old timestamps).
/// Marker 35 adds hot-path indexes and only drops named retired duplicates;
/// marker 36 adds covering partial indexes and unfiltered approval sorting.
/// A global bootstrap deadline must still be checked at its outer boundary,
/// including after the legacy optional planner-stat refresh.
fn migrate_with_refresh(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
    mut refresh: impl FnMut(&Connection) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    statements(transaction, MAINTENANCE)?;
    for version in [20, 21] {
        record(transaction, version, &now())?;
    }
    if !applied(transaction, 35)? {
        statements(transaction, HOT_PATH)?;
        for index in RETIRED {
            transaction.execute(&format!("drop index if exists {index}"), [])?;
        }
        refresh(transaction)?;
        record(transaction, 35, &now())?;
    }
    if !applied(transaction, 36)? {
        statements(transaction, OUTBOX_APPROVAL)?;
        refresh(transaction)?;
        record(transaction, 36, &now())?;
    }
    Ok(())
}

/// Historical live/legacy initializer semantics: optimizer refreshes are
/// preserved exactly, including SQLite's internal statistics tables.
#[cfg(test)]
pub(super) fn migrate(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    migrate_with_refresh(transaction, now, refresh_planner_stats)
}

/// Fresh recovery serialization excludes SQLite-owned sqlite_* statistics
/// from its generated schema. In a proven-empty unpublished stage, keep all
/// index DDL and marker timing but do not create planner statistics that the
/// existing stage would not carry. Never remove or hide existing stats.
pub(super) fn migrate_fresh_stage(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    if transaction
        .prepare("select 1 from sqlite_schema where name glob 'sqlite_stat*'")?
        .exists([])?
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    migrate_with_refresh(transaction, now, |_| Ok(()))
}

#[cfg(test)]
#[path = "sqlite_store_maintenance_schema_tests.rs"]
mod tests;
