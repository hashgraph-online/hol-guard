//! Approval and Review outbox phases of the standalone schema migration.
//!
//! Reuse the resident's exact queue identity, canonical event serializer and
//! delivery digest. No signing key, OAuth session, resident launch, delivery,
//! or approval action is created here. The complete initializer owns the
//! dedicated transaction and places each phase in its original order.

use rusqlite::{Connection, Transaction};
use serde_json::{json, Value};

use crate::guard_store_db::{exec, query_all, query_one, Row, StoreError, StoreResult};
use crate::guard_store_json::{dumps_sorted, py_strip};
use crate::guard_store_outbox_append::{payload_json, uuid4_hex};
use crate::guard_store_outbox_decode::{EVENT_SCHEMA_NAME, EVENT_SCHEMA_VERSION, SNAPSHOT_COLUMNS};
use crate::guard_store_outbox_identity::payload_digest;

#[path = "sqlite_store_approval_schema_sql.rs"]
mod sql;
#[path = "sqlite_store_approval_schema_triggers.rs"]
mod triggers;

const OUTBOX_MIGRATION: i64 = 25;
const RETIRED_MARKER: &str = "guard_review_outbox_events_migrated";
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
pub(super) fn migrate_requests(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> StoreResult<()> {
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

fn invalid() -> StoreError {
    StoreError::Invalid("native_guard_store_bootstrap_outbox_value_unrepresentable")
}

fn field<'a>(row: &'a Row, name: &str) -> StoreResult<&'a Value> {
    row.get(name).ok_or_else(invalid)
}

fn string<'a>(row: &'a Row, name: &str) -> StoreResult<&'a str> {
    field(row, name)?.as_str().ok_or_else(invalid)
}

fn integer(row: &Row, name: &str) -> StoreResult<i64> {
    field(row, name)?.as_i64().ok_or_else(invalid)
}

/// Historical identity fields have TEXT affinity. Null and exact strings
/// retain their stored bytes. An out-of-contract BLOB/nontext field cannot
/// receive a guessed delivery binding or a digest over a Rust-only spelling.
/// Keep the original database transaction unmodified on that failure.
fn identity(row: &Row) -> StoreResult<[Value; 5]> {
    let mut values = [
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
    ];
    for (value, name) in values.iter_mut().zip(BINDING) {
        let raw = field(row, name)?;
        if !raw.is_null() && !raw.is_string() {
            return Err(invalid());
        }
        *value = raw.clone();
    }
    Ok(values)
}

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

fn ready(binding: &[Value; 5]) -> bool {
    binding.iter().all(|value| {
        value
            .as_str()
            .is_some_and(|text| !py_strip(text).is_empty())
    })
}

/// The old v25 upgrade re-hashes all retained events against the exact stored
/// binding unless that specific marker already exists. Sequence columns
/// still repair even when the marker is present.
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
    for row in query_all(
        connection,
        "select stream_sequence, payload_json, oauth_source, oauth_subject_hash, \
         workspace_id, machine_id, machine_installation_id from guard_review_outbox_events",
        &[],
    )? {
        let binding = identity(&row)?;
        let payload = string(&row, "payload_json")?;
        let sequence = integer(&row, "stream_sequence")?;
        exec(
            connection,
            "update guard_review_outbox_events set payload_hash = ? where stream_sequence = ?",
            &[
                Value::from(digest(payload, &binding)),
                Value::from(sequence),
            ],
        )?;
    }
    Ok(())
}

fn marker_payload(row: &Row) -> StoreResult<String> {
    dumps_sorted(&json!({
        "schema": EVENT_SCHEMA_NAME,
        "localRequestId": string(row,"local_request_id")?,
        "eventType": MIGRATED_EVENT,
        "occurredAt": string(row,"changed_at")?,
        "retiredSequence": integer(row,"sequence")?,
    }))
    .ok_or_else(invalid)
}

fn retired_payload(
    connection: &Connection,
    row: &Row,
    snapshot_complete: bool,
) -> StoreResult<(String, Option<&'static str>)> {
    let request_id = string(row, "local_request_id")?;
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
    // Select only the exact canonical snapshot columns. Python SELECT * then
    // selected these keys; an unrelated extra column is not payload evidence.
    let request = query_one(
        connection,
        &format!(
            "select {} from approval_requests where request_id=?",
            SNAPSHOT_COLUMNS.join(", ")
        ),
        &[Value::from(request_id)],
    )?
    .ok_or_else(invalid)?;
    let payload = payload_json(&request, MIGRATED_EVENT, string(row, "changed_at")?, false)?;
    let source_quarantine = (field(&request, "oauth_source")? != field(row, "oauth_source")?)
        .then_some("retired_request_source_ambiguous");
    Ok((payload, source_quarantine))
}

fn optional_text(row: &Row, name: &str) -> StoreResult<Value> {
    let value = field(row, name)?;
    if !value.is_null() && !value.is_string() {
        return Err(invalid());
    }
    Ok(value.clone())
}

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
        for row in query_all(connection, sql::RETIRED_ROWS, &[])? {
            let (payload, source_quarantine) =
                retired_payload(connection, &row, snapshot_complete)?;
            let binding = identity(&row)?;
            let quarantine_reason = source_quarantine
                .or_else(|| (!ready(&binding)).then_some("retired_identity_incomplete"));
            let reason = quarantine_reason.map_or(Value::Null, Value::from);
            let status = if quarantine_reason.is_none() {
                "ready"
            } else {
                "quarantined"
            };
            let request_id = Value::from(string(&row, "local_request_id")?);
            let sequence = Value::from(integer(&row, "sequence")?);
            let changed_at = Value::from(string(&row, "changed_at")?);
            let payload_hash = digest(&payload, &binding);
            let mut event = vec![
                Value::from(uuid4_hex()?),
                request_id.clone(),
                sequence.clone(),
                Value::from(EVENT_SCHEMA_VERSION),
                Value::from(payload),
                Value::from(payload_hash),
                changed_at.clone(),
            ];
            event.extend(binding.iter().cloned());
            event.extend([
                Value::from(status),
                reason,
                Value::from(integer(&row, "attempt_count")?),
                optional_text(&row, "next_attempt_at")?,
                optional_text(&row, "last_error")?,
            ]);
            exec(connection, sql::RETIRED_EVENT, &event)?;
            let mut sequence_values = vec![request_id, sequence, changed_at];
            sequence_values.extend(binding);
            exec(connection, sql::RETIRED_SEQUENCE, &sequence_values)?;
        }
        connection.execute("drop table guard_live_request_outbox", [])?;
    }
    connection.execute(sql::MIGRATE_MARKER, [RETIRED_MARKER, now])?;
    Ok(())
}

/// Exact old v25 outbox upgrade and retired rows before replacing triggers.
/// Caller supplies one captured timestamp, as the historical ensure call does.
pub(super) fn outbox(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    preflight(transaction)?;
    ensure_column(transaction, "approval_requests", "oauth_source", "text")?;
    statements(transaction, sql::OUTBOX)?;
    upgrade_outbox(transaction)?;
    migrate_retired(transaction, now)?;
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
pub(super) fn reopen_wait_timeout(transaction: &Transaction<'_>) -> StoreResult<()> {
    preflight(transaction)?;
    transaction.execute(sql::REOPEN_WAIT_TIMEOUT, [])?;
    Ok(())
}

/// Finalize only empty trigger-written payload digests, after every migration
/// phase (including late reopen) and before the dedicated transaction commits.
/// The existing native finalizer owns the digest, but refuses malformed values
/// here rather than guessing a replacement binding.
pub(super) fn finalize(transaction: &Transaction<'_>) -> StoreResult<i64> {
    preflight(transaction)?;
    for row in query_all(transaction,
        "select payload_json, oauth_source, oauth_subject_hash, workspace_id, machine_id, machine_installation_id \
         from guard_review_outbox_events where payload_hash = ''",&[])? {
        let _ = string(&row,"payload_json")?;
        let _ = identity(&row)?;
    }
    crate::guard_store_op::finalize_payload_hashes(transaction)?;
    // Catch overflow caused by trigger increments inside this transaction.
    preflight(transaction)?;
    crate::guard_store_op::outbox_generation(transaction)
}

#[cfg(test)]
#[path = "sqlite_store_approval_schema_tests.rs"]
mod tests;
