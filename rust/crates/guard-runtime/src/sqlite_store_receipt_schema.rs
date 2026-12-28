//! Receipt-domain phases of the proposed standalone schema initializer.
//!
//! The caller owns the single immediate transaction. No connection, lock,
//! credential, resident, or recovery dispatch is opened here. The global
//! initializer must invoke these phases in historical order around its other
//! domain migrations; do not use this as a standalone complete-store upgrade.

#[cfg(test)]
use rusqlite::TransactionBehavior;
use rusqlite::{Connection, Transaction};

#[path = "sqlite_store_receipt_schema_sql.rs"]
mod sql;

/// Python's schema connection has foreign_keys disabled. In particular v5
/// copies envelopes before dropping their referenced parent table; with
/// foreign_keys ON SQLite would cascade-delete those copies. Match the
/// historical connection semantics only for the dedicated bootstrap
/// transaction, before BEGIN. Do not change normal resident connections.
pub(super) fn foreign_keys(connection: &Connection) -> rusqlite::Result<bool> {
    connection.pragma_query_value(None, "foreign_keys", |row| row.get(0))
}

pub(super) fn set_foreign_keys(connection: &Connection, enabled: bool) -> rusqlite::Result<()> {
    connection.pragma_update(None, "foreign_keys", enabled)?;
    if foreign_keys(connection)? != enabled {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(())
}

/// Own the dedicated bootstrap connection throughout the transaction. A
/// rollback, begin/commit failure, restoration failure or unwind drops it,
/// so an unverified FK-OFF connection cannot escape into ordinary store work.
/// Return the connection only after commit, autocommit and exact FK restore.
#[cfg(test)]
pub(super) fn with_schema_transaction<T, E: From<rusqlite::Error>>(
    mut connection: Connection,
    run: impl FnOnce(&Transaction<'_>) -> Result<T, E>,
) -> Result<(Connection, T), E> {
    if !connection.is_autocommit() {
        return Err(rusqlite::Error::InvalidQuery.into());
    }
    let prior = foreign_keys(&connection)?;
    set_foreign_keys(&connection, false)?;
    let outcome = match connection.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(transaction) => match run(&transaction) {
            Ok(value) => transaction.commit().map(|()| value).map_err(E::from),
            Err(error) => match transaction.rollback() {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(rollback_error.into()),
            },
        },
        Err(error) => Err(error.into()),
    };
    // A pragma assignment in an active transaction silently does nothing.
    // Do not return this connection even if querying its old mode agrees.
    if !connection.is_autocommit() {
        return Err(rusqlite::Error::InvalidQuery.into());
    }
    set_foreign_keys(&connection, prior)?;
    outcome.map(|value| (connection, value))
}

fn statements(connection: &Connection, statements: &[&str]) -> rusqlite::Result<()> {
    for statement in statements {
        connection.execute(statement, [])?;
    }
    Ok(())
}

fn has_column(connection: &Connection, table: &str, name: &str) -> rusqlite::Result<bool> {
    let mut query = connection.prepare("select 1 from pragma_table_info(?1) where name = ?2")?;
    query.exists([table, name])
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

/// Runtime receipt base and envelope tables: these historically precede the
/// schema_migrations declaration in the full initializer.
pub(super) fn base(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    transaction.execute(sql::BASE, [])?;
    transaction.execute(sql::ENVELOPE, [])?;
    Ok(())
}

/// Original native receipt declarations land later in the initial statement
/// list, after the threat-intel matches schema and schema_migrations exist.
#[cfg(test)]
pub(super) fn native_base(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    statements(transaction, sql::NATIVE)?;
    statements(transaction, sql::NATIVE_LEGACY_MARKERS)
}

pub(super) fn native_base_fresh(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    statements(transaction, sql::NATIVE)?;
    for version in [26, 29] {
        record(transaction, version, &now())?;
    }
    Ok(())
}

/// Native binding upgrade at the original early initialization boundary.
/// Missing legacy bindings remain NULL; this never invents proof.
pub(super) fn binding(transaction: &Transaction<'_>, now: &str) -> rusqlite::Result<()> {
    if !has_column(
        transaction,
        "native_hook_decision_receipts",
        "command_extensions_json",
    )? {
        transaction.execute(
            &format!(
                "alter table native_hook_decision_receipts add column {}",
                sql::BINDING_COLUMN
            ),
            [],
        )?;
    }
    record(transaction, 28, now)
}

/// Runtime receipt columns and the v5 envelope/rowid migration. This runs
/// before approval/outbox schema updates and before receipt rollup triggers.
fn receipt_columns(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    // Foreign-key mode cannot be changed inside a transaction. Refuse
    // before the first schema write rather than risk a cascading deletion.
    if foreign_keys(transaction)? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    for (name, declaration) in [
        ("capabilities_summary", "text not null default ''"),
        ("scanner_evidence_json", "text not null default '[]'"),
        ("diff_summary", "text"),
        ("approval_source", "text"),
        ("approval_request_id", "text"),
        ("raw_command_text", "text"),
    ] {
        if !has_column(transaction, "runtime_receipts", name)? {
            transaction.execute(
                &format!("alter table runtime_receipts add column {name} {declaration}"),
                [],
            )?;
        }
    }
    transaction.execute(sql::ENVELOPE, [])?;
    Ok(())
}

#[cfg(test)]
pub(super) fn migrate_receipts(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    receipt_columns(transaction)?;
    if !applied(transaction, 5)? {
        if has_column(transaction, "runtime_receipts", "action_envelope_json")? {
            statements(transaction, sql::V5)?;
        }
        record(transaction, 5, &now())?;
    }
    Ok(())
}

/// Fresh recovery has no legacy receipt envelope column or receipt rows.
pub(super) fn migrate_receipts_fresh(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    if has_column(transaction, "runtime_receipts", "action_envelope_json")?
        || applied(transaction, 5)?
        || transaction
            .prepare("select 1 from runtime_receipts limit 1")?
            .exists([])?
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    receipt_columns(transaction)?;
    record(transaction, 5, &now())
}

/// Receipt indexes, dirty triggers and pending rollup rebuild markers.
/// Call only after the approval columns/outbox and sync_state are present.
pub(super) fn rollups(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> rusqlite::Result<()> {
    statements(transaction, sql::RECEIPT_INDEXES)?;
    statements(transaction, sql::ROLLUP)?;
    statements(transaction, sql::ROLLUP_INDEXES)?;
    for version in [6, 16] {
        if !applied(transaction, version)? {
            transaction.execute(
                "insert into sync_state (state_key, payload_json, updated_at) values (?, '{}', ?) \
                 on conflict(state_key) do update set updated_at = excluded.updated_at",
                ["receipt_rollups_rebuild_pending", &now()],
            )?;
            record(transaction, version, &now())?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "sqlite_store_receipt_schema_tests.rs"]
mod tests;
