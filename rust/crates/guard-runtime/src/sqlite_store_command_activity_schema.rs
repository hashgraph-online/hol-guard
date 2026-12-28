//! Complete command activity schema domain for the dedicated standalone
//! initializer. The declarations, explicit validation, seed rows, marker
//! order and per-phase savepoints mirror the previous runtime. No command
//! execution, evidence publication, retention pass or policy action occurs.
use rusqlite::{Connection, OptionalExtension, Transaction};

use crate::guard_store_db::{StoreError, StoreResult};
use crate::sqlite_store_general_schema::statements as execute_statements;

#[path = "sqlite_store_command_activity_schema_sql.rs"]
mod base_sql;
#[path = "sqlite_store_command_activity_secondary_sql.rs"]
mod other_sql;

#[path = "sqlite_store_command_activity_schema_validation.rs"]
mod validation;
use validation::{
    validate_health_object, validate_indexes, validate_objects, validate_table, API_TABLES,
    DISPLAY, HEALTH, HEALTH_ACTIVE, MAINTENANCE_TABLES, MAIN_TABLES,
};

fn runtime(message: impl Into<String>) -> StoreError {
    StoreError::Runtime(message.into())
}

pub(super) fn execute(connection: &Connection, statements: &[&str]) -> StoreResult<()> {
    execute_statements(connection, statements).map_err(StoreError::from)
}

pub(super) fn record(connection: &Connection, version: i64, now: &str) -> StoreResult<()> {
    connection.execute(
        "insert or ignore into schema_migrations (version, applied_at) values (?, ?)",
        rusqlite::params![version, now],
    )?;
    Ok(())
}

/// Preserve the old phase savepoint rollback boundaries within the future
/// dedicated whole-schema transaction. A failed rollback/release is itself
/// fatal to that transaction; the owning wrapper discards the connection.
pub(super) fn phase(
    transaction: &Transaction<'_>,
    name: &'static str,
    run: impl FnOnce(&Connection) -> StoreResult<()>,
) -> StoreResult<()> {
    transaction.execute_batch(&format!("savepoint {name}"))?;
    match run(transaction) {
        Ok(()) => {
            transaction.execute_batch(&format!("release {name}"))?;
            Ok(())
        }
        Err(error) => {
            transaction.execute_batch(&format!("rollback to {name}"))?;
            transaction.execute_batch(&format!("release {name}"))?;
            Err(error)
        }
    }
}

fn main(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(transaction, "command_activity_schema_v1", |connection| {
        execute(connection, base_sql::MAIN)?;
        for table in MAIN_TABLES {
            validate_table(connection, table)?;
        }
        validate_indexes(connection)?;
        validate_objects(connection, base_sql::MAIN, "", true)?;
        record(connection, 10, now)
    })
}

fn health(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(
        transaction,
        "command_activity_health_schema_v1",
        |connection| {
            connection.execute(other_sql::HEALTH, [])?;
            validate_health_object(connection, &HEALTH, other_sql::HEALTH)?;
            connection.execute(other_sql::HEALTH_SEEDS[0], [other_sql::HEALTH_VERSION])?;
            let version: Option<String> = connection
                .query_row(
                    "select schema_version from command_activity_health where singleton=1",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            if version.as_deref() != Some(other_sql::HEALTH_VERSION) {
                return Err(runtime("incompatible command_activity_health singleton"));
            }
            connection.execute(other_sql::HEALTH_ACTIVE, [])?;
            validate_health_object(connection, &HEALTH_ACTIVE, other_sql::HEALTH_ACTIVE)?;
            connection.execute(other_sql::HEALTH_SEEDS[1], [])?;
            if !connection
                .prepare("select 1 from command_activity_health_active where singleton=1")?
                .exists([])?
            {
                return Err(runtime(
                    "incompatible command_activity_health_active singleton",
                ));
            }
            record(connection, 11, now)?;
            record(connection, 19, now)
        },
    )
}

fn maintenance(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(
        transaction,
        "command_activity_maintenance_schema_v1",
        |connection| {
            execute(connection, other_sql::MAINTENANCE)?;
            connection.execute(
                other_sql::MAINTENANCE_SEED,
                [other_sql::MAINTENANCE_VERSION],
            )?;
            for table in MAINTENANCE_TABLES {
                validate_table(connection, table)?;
            }
            validate_objects(connection, other_sql::MAINTENANCE, "maintenance ", false)?;
            let version: Option<String> = connection
                .query_row(
                    "select schema_version from command_activity_maintenance where singleton=1",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            if version.as_deref() != Some(other_sql::MAINTENANCE_VERSION) {
                return Err(runtime(
                    "incompatible command_activity_maintenance singleton",
                ));
            }
            record(connection, 12, now)
        },
    )
}

fn api(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(
        transaction,
        "command_activity_api_schema_v1",
        |connection| {
            execute(connection, other_sql::API)?;
            for table in API_TABLES {
                validate_table(connection, table)?;
            }
            validate_objects(connection, other_sql::API, "API ", false)?;
            if other_sql::API.len() != 13 {
                return Err(runtime("incomplete command activity API schema"));
            }
            record(connection, 13, now)
        },
    )
}

fn display(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(
        transaction,
        "command_activity_display_schema_v1",
        |connection| {
            execute(connection, other_sql::DISPLAY)?;
            validate_table(connection, &DISPLAY)?;
            validate_objects(connection, other_sql::DISPLAY, "display ", false)?;
            if other_sql::DISPLAY.len() != 3 {
                return Err(runtime("incomplete command activity display schema"));
            }
            record(connection, 27, now)
        },
    )
}

/// Original contiguous order (after resume schema, before evidence schema).
/// Each phase consumes a fresh timestamp; health's 11/19 markers share one.
pub(super) fn migrate(
    transaction: &Transaction<'_>,
    now: &mut impl FnMut() -> String,
) -> StoreResult<()> {
    main(transaction, &now())?;
    health(transaction, &now())?;
    maintenance(transaction, &now())?;
    api(transaction, &now())?;
    display(transaction, &now())
}

#[cfg(test)]
#[path = "sqlite_store_command_activity_schema_tests.rs"]
mod tests;

pub(super) fn validate_declared_objects(
    connection: &Connection,
    statements: &[&str],
    family: &str,
    allow_unique: bool,
) -> StoreResult<()> {
    validate_objects(connection, statements, family, allow_unique)
}
