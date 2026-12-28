//! Approval and Review outbox phases of the standalone schema migration.
//!
//! Reuse the resident's exact queue identity, canonical event serializer and
//! delivery digest. No signing key, OAuth session, resident launch, delivery,
//! or approval action is created here. The complete initializer owns the
//! dedicated transaction and places each phase in its original order.

#[cfg(test)]
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, Transaction};
#[cfg(test)]
use serde_json::json;
use serde_json::Value;

#[cfg(test)]
use crate::guard_store_db::query_all;
use crate::guard_store_db::{query_one, Row, StoreError, StoreResult};
#[cfg(test)]
use crate::guard_store_json::{dumps_sorted, py_strip};
#[cfg(test)]
use crate::guard_store_outbox_append::{payload_json, uuid4_hex};
#[cfg(test)]
use crate::guard_store_outbox_decode::{EVENT_SCHEMA_NAME, EVENT_SCHEMA_VERSION, SNAPSHOT_COLUMNS};
#[cfg(test)]
use crate::guard_store_outbox_identity::payload_digest;

#[path = "sqlite_store_approval_schema_fresh.rs"]
mod fresh;
#[cfg(test)]
#[path = "sqlite_store_approval_schema_legacy_values.rs"]
mod raw;
#[path = "sqlite_store_approval_schema_sql.rs"]
mod sql;
#[path = "sqlite_store_approval_schema_triggers.rs"]
mod triggers;

const OUTBOX_MIGRATION: i64 = 25;
const RETIRED_MARKER: &str = "guard_review_outbox_events_migrated";
#[cfg(test)]
const MIGRATED_EVENT: &str = "review.request.snapshot_migrated";
const BINDING: [&str; 5] = [
    "oauth_source",
    "oauth_subject_hash",
    "workspace_id",
    "machine_id",
    "machine_installation_id",
];

fn statements(connection: &Connection, values: &[&str]) -> StoreResult<()> {
    for statement in values {
        connection.execute(statement, [])?;
    }
    Ok(())
}

fn has_column(connection: &Connection, table: &str, name: &str) -> StoreResult<bool> {
    Ok(connection
        .prepare("select 1 from pragma_table_info(?1) where name=?2")?
        .exists([table, name])?)
}

fn table_exists(connection: &Connection, name: &str) -> StoreResult<bool> {
    Ok(connection
        .prepare("select 1 from sqlite_master where type='table' and name=?")?
        .exists([name])?)
}

fn applied(connection: &Connection, version: i64) -> StoreResult<bool> {
    Ok(connection
        .prepare("select 1 from schema_migrations where version=?")?
        .exists([version])?)
}

fn record(connection: &Connection, version: i64, now: &str) -> StoreResult<()> {
    connection.execute(
        "insert or ignore into schema_migrations (version, applied_at) values (?, ?)",
        rusqlite::params![version, now],
    )?;
    Ok(())
}

fn ensure_column(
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

/// Before any global schema mutation, verify the existing durable wake
/// counter has its declared nonnegative INTEGER representation. SQLite's
/// arithmetic in the wake triggers could otherwise turn malformed text or
/// overflowed REAL state into a new, apparently valid generation. An absent
/// table or singleton row keeps the historical zero result. Unrepresentable
/// counters fail closed on the untouched database; never coerce them to zero.
pub(super) fn preflight(transaction: &Transaction<'_>) -> StoreResult<()> {
    if !table_exists(transaction, "guard_review_outbox_wake_state")? {
        return Ok(());
    }
    if let Some(row) = query_one(
        transaction,
        "select generation from guard_review_outbox_wake_state where singleton = 1",
        &[],
    )? {
        if integer(&row, "generation")? < 0 {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Initial approval table, after the other base declarations that precede
/// approval_schema_statement in the historical initializer.
pub(super) fn base(transaction: &Transaction<'_>) -> StoreResult<()> {
    preflight(transaction)?;
    transaction.execute(sql::APPROVAL_BASE, [])?;
    Ok(())
}

/// After runtime receipt v5 conversion and before outbox schema/receipt
/// rollups. Watch-only flags are participants in the original migration and
/// cannot be silently rewritten by later queue reconciliation.
fn request_columns(transaction: &Transaction<'_>) -> StoreResult<()> {
    preflight(transaction)?;
    for &(name, declaration) in sql::APPROVAL_COLUMNS {
        ensure_column(transaction, "approval_requests", name, declaration)?;
    }
    for name in [
        "guard_version",
        "first_seen_guard_version",
        "last_seen_guard_version",
        "oauth_source",
    ] {
        ensure_column(transaction, "approval_requests", name, "text")?;
    }
    ensure_column(
        transaction,
        "approval_requests",
        "watch_only_observation",
        "integer not null default 0",
    )?;
    Ok(())
}

#[cfg(test)]
pub(super) fn migrate_requests(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> StoreResult<()> {
    request_columns(transaction)?;
    if !applied(transaction, 23)? {
        transaction.execute(sql::WATCH_ONLY, [])?;
        record(transaction, 23, &now())?;
    }
    if !applied(transaction, 3)? {
        // A selected current engine already owns the pure queue identity
        // implementation, so it can derive locally without provisioning a
        // resident during its schema writer transaction. The actual prior
        // selected runtime still runs the unchanged Python unavailable path.
        crate::guard_store_approval_backfill::backfill(transaction)?;
        // Do not mark the process-global backfill cache here. Only the
        // eventual whole schema commit can settle that cache, if needed.
        record(transaction, 3, &now())?;
    }
    if !applied(transaction, 9)? {
        transaction.execute("drop index if exists idx_approval_group_status", [])?;
    }
    statements(transaction, sql::APPROVAL_INDEXES)
}

pub(super) fn migrate_requests_fresh(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> StoreResult<()> {
    fresh::requests(transaction, now)
}

fn invalid() -> StoreError {
    StoreError::Invalid("native_guard_store_bootstrap_outbox_value_unrepresentable")
}

fn field<'a>(row: &'a Row, name: &str) -> StoreResult<&'a Value> {
    row.get(name).ok_or_else(invalid)
}

#[cfg(test)]
fn string<'a>(row: &'a Row, name: &str) -> StoreResult<&'a str> {
    field(row, name)?.as_str().ok_or_else(invalid)
}

fn integer(row: &Row, name: &str) -> StoreResult<i64> {
    field(row, name)?.as_i64().ok_or_else(invalid)
}

// Normal TEXT/null digest helpers remain test oracles for well-formed rows.
#[cfg(test)]
fn identity(row: &Row) -> StoreResult<[Value; 5]> {
    let mut values = [
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
    ];
    for (value, name) in values.iter_mut().zip(BINDING) {
        *value = field(row, name)?.clone();
    }
    Ok(values)
}

#[cfg(test)]
fn digest(payload: &str, binding: &[Value; 5]) -> String {
    payload_digest(
        payload,
        [
            &binding[0],
            &binding[1],
            &binding[2],
            &binding[3],
            &binding[4],
        ],
    )
}

#[cfg(test)]
fn ready(binding: &[SqlValue; 5]) -> bool {
    binding
        .iter()
        .all(|value| matches!(value, SqlValue::Text(text) if !py_strip(text).is_empty()))
}

/// The old v25 upgrade re-hashes all retained events against the exact
/// stored binding unless that specific marker already exists. Preserve raw
/// SQLite types for historical malformed rows without reassigning them.
#[cfg(test)]
fn upgrade_outbox(connection: &Connection) -> StoreResult<()> {
    for name in BINDING {
        ensure_column(
            connection,
            "guard_review_outbox_request_sequences",
            name,
            "text",
        )?;
    }
    if table_exists(connection, "schema_migrations")? && applied(connection, OUTBOX_MIGRATION)? {
        return Ok(());
    }
    for row in raw::query_raw(
        connection,
        "select stream_sequence, payload_json, oauth_source, oauth_subject_hash, \
         workspace_id, machine_id, machine_installation_id from guard_review_outbox_events",
    )? {
        rehash_raw(connection, &row)?;
    }
    Ok(())
}

#[cfg(test)]
fn rehash_raw(connection: &Connection, row: &raw::RawRow) -> StoreResult<()> {
    let binding = raw::identity(row, BINDING)?;
    let digest = raw::digest(raw::field(row, "payload_json")?, &binding)?;
    connection.execute(
        "update guard_review_outbox_events set payload_hash = ? where stream_sequence = ?",
        rusqlite::params![digest, raw::integer(row, "stream_sequence")?],
    )?;
    Ok(())
}

#[cfg(test)]
fn marker_payload(row: &raw::RawRow) -> StoreResult<String> {
    dumps_sorted(&json!({
        "schema": EVENT_SCHEMA_NAME,
        "localRequestId": raw::scalar_text(raw::field(row,"local_request_id")?)?,
        "eventType": MIGRATED_EVENT,
        "occurredAt": raw::scalar_text(raw::field(row,"changed_at")?)?,
        "retiredSequence": raw::integer(row,"sequence")?,
    }))
    .ok_or_else(invalid)
}

#[cfg(test)]
fn retired_payload(
    connection: &Connection,
    row: &raw::RawRow,
    snapshot_complete: bool,
) -> StoreResult<(String, Option<&'static str>)> {
    let request_id = raw::field(row, "local_request_id")?;
    let exists = connection
        .prepare("select 1 from approval_requests where request_id=?")?
        .exists([request_id])?;
    if !exists {
        return Ok((
            marker_payload(row)?,
            Some("retired_request_snapshot_missing"),
        ));
    }
    if !snapshot_complete {
        return Ok((
            marker_payload(row)?,
            Some("retired_request_snapshot_incomplete"),
        ));
    }
    // Existing Python would fail JSON serialization for a snapshot BLOB;
    // do not invent a redacted substitute or turn a snapshot error into a grant.
    let request = query_one(
        connection,
        &format!(
            "select {} from approval_requests where request_id=?",
            SNAPSHOT_COLUMNS.join(", ")
        ),
        &[raw::json_scalar(request_id)?],
    )?
    .ok_or_else(invalid)?;
    let occurred_at = raw::scalar_text(raw::field(row, "changed_at")?)?;
    let payload = payload_json(&request, MIGRATED_EVENT, &occurred_at, false)?;
    let source = raw::field(row, "oauth_source")?;
    let source_matches = match source {
        SqlValue::Blob(_) => false,
        _ => &raw::json_scalar(source)? == field(&request, "oauth_source")?,
    };
    Ok((
        payload,
        (!source_matches).then_some("retired_request_source_ambiguous"),
    ))
}

#[cfg(test)]
fn migrate_retired(connection: &Connection, now: &str) -> StoreResult<()> {
    if connection
        .prepare("select 1 from sync_state where state_key=?")?
        .exists([RETIRED_MARKER])?
    {
        return Ok(());
    }
    if table_exists(connection, "guard_live_request_outbox")? {
        let mut snapshot_complete = true;
        for name in SNAPSHOT_COLUMNS {
            snapshot_complete &= has_column(connection, "approval_requests", name)?;
        }
        for row in raw::query_raw(connection, sql::RETIRED_ROWS)? {
            let (payload, source_quarantine) =
                retired_payload(connection, &row, snapshot_complete)?;
            let binding = raw::identity(&row, BINDING)?;
            let quarantine_reason = source_quarantine
                .or_else(|| (!ready(&binding)).then_some("retired_identity_incomplete"));
            let reason = quarantine_reason
                .map_or(SqlValue::Null, |reason| SqlValue::Text(reason.to_owned()));
            let status = if quarantine_reason.is_none() {
                "ready"
            } else {
                "quarantined"
            };
            let request_id = raw::field(&row, "local_request_id")?.clone();
            let sequence = SqlValue::Integer(raw::integer(&row, "sequence")?);
            let changed_at = raw::field(&row, "changed_at")?.clone();
            let payload = SqlValue::Text(payload);
            let payload_hash = raw::digest(&payload, &binding)?;
            let mut event = vec![
                SqlValue::Text(uuid4_hex()?),
                request_id.clone(),
                sequence.clone(),
                SqlValue::Integer(EVENT_SCHEMA_VERSION),
                payload,
                SqlValue::Text(payload_hash),
                changed_at.clone(),
            ];
            event.extend(binding.iter().cloned());
            event.extend([
                SqlValue::Text(status.to_owned()),
                reason,
                raw::field(&row, "attempt_count")?.clone(),
                raw::field(&row, "next_attempt_at")?.clone(),
                raw::field(&row, "last_error")?.clone(),
            ]);
            connection.execute(sql::RETIRED_EVENT, rusqlite::params_from_iter(event))?;
            let mut sequence_values = vec![request_id, sequence, changed_at];
            sequence_values.extend(binding);
            connection.execute(
                sql::RETIRED_SEQUENCE,
                rusqlite::params_from_iter(sequence_values),
            )?;
        }
        connection.execute("drop table guard_live_request_outbox", [])?;
    }
    connection.execute(sql::MIGRATE_MARKER, [RETIRED_MARKER, now])?;
    Ok(())
}

/// Exact old v25 outbox upgrade and retired rows before replacing triggers.
/// Caller supplies one captured timestamp, as the historical ensure call does.
#[cfg(test)]
pub(super) fn outbox(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    outbox_base(transaction)?;
    upgrade_outbox(transaction)?;
    migrate_retired(transaction, now)?;
    finish_outbox(transaction, now)
}

fn outbox_base(transaction: &Transaction<'_>) -> StoreResult<()> {
    preflight(transaction)?;
    ensure_column(transaction, "approval_requests", "oauth_source", "text")?;
    statements(transaction, sql::OUTBOX)
}

pub(super) fn outbox_fresh(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    fresh::outbox(transaction, now)
}

fn finish_outbox(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    statements(
        transaction,
        &[
            "drop trigger if exists guard_live_request_outbox_after_insert",
            "drop trigger if exists guard_live_request_outbox_after_update",
            "drop trigger if exists guard_review_outbox_after_insert",
            "drop trigger if exists guard_review_outbox_after_update",
        ],
    )?;
    statements(transaction, triggers::TRIGGERS)?;
    if table_exists(transaction, "schema_migrations")? {
        record(transaction, OUTBOX_MIGRATION, now)?;
    }
    Ok(())
}

/// Marker9 is settled only after outbox schema has upgraded.
pub(super) fn after_outbox(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> StoreResult<()> {
    if !applied(transaction, 9)? {
        record(transaction, 9, &now())?;
    }
    Ok(())
}

/// Last approval operation after storage maintenance/index migration.
#[cfg(test)]
pub(super) fn reopen_wait_timeout(transaction: &Transaction<'_>) -> StoreResult<()> {
    preflight(transaction)?;
    transaction.execute(sql::REOPEN_WAIT_TIMEOUT, [])?;
    Ok(())
}

/// Finalize trigger-written hashes after every phase, before commit. Legacy
/// malformed empty-hash rows require their original Python scalar spellings;
/// rehash only that subset first. The unmodified ordinary native finalizer
/// then handles the remaining TEXT/null rows. Neither operation rebinds rows.
#[cfg(test)]
pub(super) fn finalize(transaction: &Transaction<'_>) -> StoreResult<i64> {
    preflight(transaction)?;
    for row in raw::query_raw(transaction,
        "select stream_sequence,payload_json,oauth_source,oauth_subject_hash,workspace_id,machine_id,machine_installation_id \
         from guard_review_outbox_events where payload_hash = '' and (\
         typeof(payload_json) != 'text' or typeof(oauth_source) not in ('text','null') \
         or typeof(oauth_subject_hash) not in ('text','null') or typeof(workspace_id) not in ('text','null') \
         or typeof(machine_id) not in ('text','null') or typeof(machine_installation_id) not in ('text','null'))")? {
        rehash_raw(transaction,&row)?;
    }
    crate::guard_store_op::finalize_payload_hashes(transaction)?;
    preflight(transaction)?;
    crate::guard_store_op::outbox_generation(transaction)
}

pub(super) fn finalize_fresh(transaction: &Transaction<'_>) -> StoreResult<i64> {
    fresh::finalize(transaction)
}

#[cfg(test)]
#[path = "sqlite_store_approval_schema_tests.rs"]
mod tests;
