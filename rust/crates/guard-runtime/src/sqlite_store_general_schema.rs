//! General structural phases of the proposed standalone schema initializer.
//!
//! These only declare and repair historical schema shape. No authority is
//! granted, credentials inspected, or connection/lock opened. The owning
//! transaction must call each phase at its original boundary.

use rusqlite::{Connection, Transaction};

#[path = "sqlite_store_general_schema_sql.rs"]
mod sql;

/// Execute the ordered statements individually, stopping at the first SQLite error.
pub(super) fn statements(connection: &Connection, values: &[&str]) -> rusqlite::Result<()> {
    for statement in values {
        connection.execute(statement, [])?;
    }
    Ok(())
}

/// Match the exact stored column name; missing tables or columns return false.
pub(super) fn has_column(
    connection: &Connection,
    table: &str,
    name: &str,
) -> rusqlite::Result<bool> {
    connection
        .prepare("select 1 from pragma_table_info(?1) where name = ?2")?
        .exists([table, name])
}

pub(super) fn before_receipts(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    statements(transaction, sql::BEFORE_RECEIPTS)
}

pub(super) fn after_receipts(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    statements(transaction, sql::AFTER_RECEIPTS)
}

/// Historical order retains repeated connect-state declaration. Approval
/// base follows this phase, and precedes cache declarations.
pub(super) fn connect_base(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    statements(transaction, sql::CONNECT)
}

pub(super) fn cache_base(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    statements(transaction, sql::CACHE)
}

/// The historical native-receipt statement list starts with this cache
/// declaration before declaring native decision receipt tables.
pub(super) fn threat_matches_base(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    transaction.execute(sql::THREAT_MATCHES, [])?;
    Ok(())
}

fn ensure_columns(
    transaction: &Transaction<'_>,
    table: &str,
    columns: &[(&str, &str)],
) -> rusqlite::Result<()> {
    for (name, declaration) in columns {
        if !has_column(transaction, table, name)? {
            transaction.execute(
                &format!("alter table {table} add column {name} {declaration}"),
                [],
            )?;
        }
    }
    Ok(())
}

fn record_missing(
    transaction: &Transaction<'_>,
    version: i64,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    if !transaction
        .prepare("select 1 from schema_migrations where version = ?")?
        .exists([version])?
    {
        transaction.execute(
            "insert or ignore into schema_migrations (version, applied_at) values (?, ?)",
            rusqlite::params![version, now()],
        )?;
    }
    Ok(())
}

/// After the MCP request phase, before policy columns and receipt migration.
pub(super) fn cache_indexes(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    record_missing(transaction, 4, now)?;
    statements(transaction, sql::CACHE_INDEXES)
}

/// Historical column additions precede indexes that reference those columns.
/// Existing values, including unsigned legacy rows, are not changed or signed.
pub(super) fn policy_columns_and_indexes(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    ensure_columns(
        transaction,
        "policy_decisions",
        &[
            ("publisher", "text"),
            ("artifact_hash", "text"),
            ("owner", "text"),
            ("source", "text not null default 'local'"),
            ("expires_at", "text"),
            ("integrity_version", "integer"),
            ("integrity_generation", "integer"),
            ("payload_hash", "text"),
            ("payload_mac", "text"),
            ("integrity_key_id", "text"),
            ("signed_at", "text"),
            ("policy_document_schema_version", "text"),
            ("policy_document_id", "text"),
            ("policy_document_digest", "text"),
            ("policy_rule_id", "text"),
            ("policy_provenance_json", "text"),
        ],
    )?;
    statements(transaction, sql::POLICY_INDEXES)?;
    ensure_columns(
        transaction,
        "guard_local_once_approvals",
        &[
            ("integrity_version", "integer"),
            ("payload_hash", "text"),
            ("payload_mac", "text"),
            ("integrity_key_id", "text"),
            ("signed_at", "text"),
            ("authority_kind", "text"),
        ],
    )?;
    transaction.execute(
        "create index if not exists idx_guard_exact_cloud_local_once_lookup
         on guard_local_once_approvals (authority_kind, request_id, claimed_at, expires_at)",
        [],
    )?;
    Ok(())
}

fn new_device_id() -> rusqlite::Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| rusqlite::Error::InvalidQuery)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(hex::encode(bytes))
}

/// After receipt-rollup migration, before maintenance. Seed only an absent
/// local device, using the single historical clock sample and a UUID4 hex ID.
pub(super) fn attachments_and_device(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    record_missing(transaction, 7, now)?;
    record_missing(transaction, 8, now)?;
    ensure_columns(
        transaction,
        "guard_client_attachments",
        &[
            ("lease_id", "text not null default ''"),
            ("lease_expires_at", "text"),
        ],
    )?;
    if !transaction
        .prepare("select device_key from guard_devices where device_key = ?")?
        .exists(["local-device"])?
    {
        let now = now();
        let installation_id = new_device_id()?;
        transaction.execute(
            "insert into guard_devices (device_key, installation_id, device_label, created_at, updated_at)
             values (?, ?, ?, ?, ?)",
            rusqlite::params!["local-device", installation_id, "Local machine", now, now],
        )?;
    }
    Ok(())
}

/// Marker 2 follows maintenance, before the existing approval reopen/finalize
/// phase. Marker membership, not numeric maximum, determines missing work.
pub(super) fn final_marker(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    record_missing(transaction, 2, now)
}

#[cfg(test)]
#[path = "sqlite_store_general_schema_tests.rs"]
mod tests;
