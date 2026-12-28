//! Local CLI declarations for fresh private recovery staging.
//! Historical authority rebuilds remain test-only; never use this phase
//! as a live store operation.

#[cfg(test)]
use rusqlite::types::{Value as SqlValue, ValueRef};
#[cfg(test)]
use rusqlite::OptionalExtension;
use rusqlite::{params, Connection, Transaction};
use sha2::{Digest, Sha256};

#[cfg(test)]
use crate::guard_store_db::StoreError;
#[cfg(test)]
use crate::sqlite_store_local_cli_legacy_oracle::{provider_digest, tool_plan};
#[cfg(test)]
use crate::sqlite_store_local_cli_regroup::regroup;

#[path = "sqlite_store_local_cli_schema_sql.rs"]
mod sql;

const VERSION: i64 = 14;

#[cfg(test)]
#[derive(Debug)]
pub(super) enum LocalCliError {
    Store(StoreError),
    MalformedMarker,
    #[cfg(test)]
    NewerMarker(i64),
    #[cfg(test)]
    UnknownMarker(i64),
}

#[cfg(test)]
impl From<rusqlite::Error> for LocalCliError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

#[cfg(test)]
impl From<StoreError> for LocalCliError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

#[cfg(test)]
type Result<T> = std::result::Result<T, LocalCliError>;

pub(super) fn checksum(version: i64) -> String {
    hex::encode(Sha256::digest(
        format!("hol-guard.local-cli-allowlist.schema.v{version}").as_bytes(),
    ))
}

#[cfg(test)]
fn marker(connection: &Connection) -> Result<Option<(i64, String)>> {
    let raw = connection
        .query_row(
            "select version, checksum from local_cli_schema_migration where singleton = 1",
            [],
            |row| {
                Ok((
                    owned_cell(row.get_ref(0)?, 0)?,
                    owned_cell(row.get_ref(1)?, 1)?,
                ))
            },
        )
        .optional()?;
    match raw {
        None => Ok(None),
        Some((SqlValue::Integer(version), SqlValue::Text(checksum))) => {
            Ok(Some((version, checksum)))
        }
        Some(_) => Err(LocalCliError::MalformedMarker),
    }
}

/// Current check is read-only; a current authorization read must not issue
/// INSERT OR IGNORE or acquire the bootstrap writer lock.
#[cfg(test)]
pub(super) fn current(connection: &Connection) -> Result<bool> {
    let exists = connection.prepare(
        "select 1 from sqlite_master where type = 'table' and name = 'local_cli_schema_migration'",
    )?.exists([])?;
    if !exists {
        return Ok(false);
    }
    match marker(connection) {
        Ok(Some((version, found))) => Ok(version == VERSION && found == checksum(VERSION)),
        Ok(None) | Err(LocalCliError::MalformedMarker) => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
fn record(connection: &Connection, version: i64) -> rusqlite::Result<()> {
    connection.execute(
        "update local_cli_schema_migration set version = ?, checksum = ? where singleton = 1",
        params![version, checksum(version)],
    )?;
    Ok(())
}

fn execute(connection: &Connection, statements: &[&str]) -> rusqlite::Result<()> {
    for statement in statements {
        connection.execute(statement, [])?;
    }
    Ok(())
}

fn add_observation_columns(
    connection: &Connection,
    columns: &[(&str, &str)],
) -> rusqlite::Result<()> {
    for (name, definition) in columns {
        let exists = connection
            .prepare("select 1 from pragma_table_info('local_cli_observation') where name = ?")?
            .exists([name])?;
        if !exists {
            connection.execute(
                &format!("alter table local_cli_observation add column {name} {definition}"),
                [],
            )?;
        }
    }
    Ok(())
}

fn context(connection: &Connection) -> rusqlite::Result<()> {
    if !connection
        .prepare("select 1 from pragma_table_info('local_cli_observation')")?
        .exists([])?
    {
        return Ok(());
    }
    add_observation_columns(
        connection,
        &[
            ("first_blocked_cause", "text"),
            ("last_trigger_summary", "text"),
            ("last_why_now", "text"),
            ("last_harness", "text"),
            ("last_workspace_label", "text"),
            ("last_context_at", "text"),
        ],
    )
}

fn commands(connection: &Connection) -> rusqlite::Result<()> {
    execute(connection, &[sql::COMMAND, sql::COMMAND_GRANT])
}

fn mcp_catalog(connection: &Connection) -> rusqlite::Result<()> {
    execute(
        connection,
        &[
            sql::TOOL_AUTHORITY,
            sql::WORKFLOW_PROPOSAL,
            sql::MCP_CATALOG,
        ],
    )
}

fn provider_catalog(connection: &Connection) -> rusqlite::Result<()> {
    execute(
        connection,
        &[
            sql::PROVIDER_GRANT,
            sql::PROVIDER_AUTHORITY,
            sql::PROVIDER_ACTION,
        ],
    )
}

/// Own an SQLite cell without lossy coercion or a panic on invalid TEXT.
#[cfg(test)]
fn owned_cell(value: ValueRef<'_>, index: usize) -> rusqlite::Result<SqlValue> {
    Ok(match value {
        ValueRef::Null => SqlValue::Null,
        ValueRef::Integer(value) => SqlValue::Integer(value),
        ValueRef::Real(value) => SqlValue::Real(value),
        ValueRef::Text(value) => SqlValue::Text(
            std::str::from_utf8(value)
                .map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        index,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?
                .to_owned(),
        ),
        ValueRef::Blob(value) => SqlValue::Blob(value.to_vec()),
    })
}

/// Preserve the storage class of every bound cell, not a coerced text/int.
#[cfg(test)]
fn raw_ref(value: &SqlValue) -> ValueRef<'_> {
    match value {
        SqlValue::Null => ValueRef::Null,
        SqlValue::Integer(value) => ValueRef::Integer(*value),
        SqlValue::Real(value) => ValueRef::Real(*value),
        SqlValue::Text(value) => ValueRef::Text(value.as_bytes()),
        SqlValue::Blob(value) => ValueRef::Blob(value),
    }
}

#[cfg(test)]
fn rebuild_provider_rows(connection: &Connection) -> Result<()> {
    connection.execute(sql::PROVIDER_AUTHORITY, [])?;
    // Python fetchall happens before any of these writes. Keep the exact
    // SQLite binding types; identity must be representable by the old hash.
    let mut query = connection
        .prepare("select distinct cli_id, identity_hash from local_mcp_provider_action")?;
    let rows = query
        .query_map([], |row| {
            Ok((
                owned_cell(row.get_ref(0)?, 0)?,
                owned_cell(row.get_ref(1)?, 1)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (cli, identity) in rows {
        let digest = provider_digest(connection, &cli, &identity)?;
        connection.execute(
            "insert into local_mcp_provider_authority values (?, ?, ?) on conflict(cli_id, identity_hash) do update set digest = excluded.digest",
            params![cli, identity, digest],
        )?;
    }
    Ok(())
}

#[cfg(test)]
fn rebuild_tool_rows(connection: &Connection) -> Result<()> {
    execute(connection, &[sql::TOOL_AUTHORITY, sql::WORKFLOW_PROPOSAL])?;
    let mut query = connection
        .prepare("select cli_id, identity_hash, catalog_json, revision from local_mcp_catalog")?;
    let rows = query
        .query_map([], |row| {
            Ok((
                owned_cell(row.get_ref(0)?, 0)?,
                owned_cell(row.get_ref(1)?, 1)?,
                owned_cell(row.get_ref(2)?, 2)?,
                owned_cell(row.get_ref(3)?, 3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (cli, identity, raw, revision) in rows {
        let plan = tool_plan(raw_ref(&raw))?;
        connection.execute(
            "delete from local_mcp_tool_authority where cli_id = ?",
            [&cli],
        )?;
        for (name, digest) in plan {
            connection.execute(
                "insert into local_mcp_tool_authority values (?, ?, ?, ?, ?)",
                params![cli, identity, name, revision, digest],
            )?;
        }
    }
    Ok(())
}

/// Exactly one historical marker step; only the outer transaction may commit.
/// v14 readiness is pre-proven by the bootstrap owner. This test-only bool
/// does not perform or replace the future installed identity proof.
#[cfg(test)]
fn step(transaction: &Transaction<'_>, version: i64, verifier_ready: bool) -> Result<()> {
    match version {
        1 => {
            add_observation_columns(
                transaction,
                &[("source_path", "text"), ("help_status", "text")],
            )?;
            commands(transaction)?;
        }
        2 => add_observation_columns(
            transaction,
            &[
                ("surface", "text not null default 'cli'"),
                ("server_identity_hash", "text"),
                ("server_command", "text"),
                ("server_args_hash", "text"),
            ],
        )?,
        3 => execute(
            transaction,
            &[
                "alter table local_cli_observation rename to local_cli_observation_v3",
                sql::OBSERVATION_V4,
                sql::OBSERVATION_COPY,
                "drop table local_cli_observation_v3",
            ],
        )?,
        4 => add_observation_columns(transaction, &[("source_label", "text")])?,
        5 => mcp_catalog(transaction)?,
        6 => {
            commands(transaction)?;
            transaction.execute(
                "alter table local_cli_command_grant rename to local_cli_command_grant_v6",
                [],
            )?;
            commands(transaction)?;
            execute(transaction, &[
                "insert into local_cli_command_grant (cli_id, command_id, state) select cli_id, command_id, state from local_cli_command_grant_v6",
                "drop table local_cli_command_grant_v6",
            ])?;
        }
        7 => provider_catalog(transaction)?,
        8 => execute(transaction, &[sql::PROVIDER_GRANT])?,
        9 => rebuild_provider_rows(transaction)?,
        10 => rebuild_tool_rows(transaction)?,
        11 => add_observation_columns(
            transaction,
            &[("remote_origin", "text"), ("declared_sources_json", "text")],
        )?,
        12 => execute(transaction, &[sql::CAPABILITY])?,
        13 => {
            context(transaction)?;
            let _ = regroup(transaction, verifier_ready)?;
        }
        _ => return Err(LocalCliError::UnknownMarker(version)),
    }
    record(transaction, version + 1)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn migrate(transaction: &Transaction<'_>, verifier_ready: bool) -> Result<()> {
    transaction.execute(sql::MARKER, [])?;
    if let Some((mut version, found)) = marker(transaction)? {
        if version > VERSION {
            return Err(LocalCliError::NewerMarker(version));
        }
        if !(1..=VERSION).contains(&version) || found != checksum(version) {
            return Err(LocalCliError::UnknownMarker(version));
        }
        while version < VERSION {
            step(transaction, version, verifier_ready)?;
            version += 1;
        }
    } else {
        insert_current_marker(transaction)?;
    }
    ensure_current_tables(transaction)?;
    Ok(())
}

/// Verify the new marker without decoding historical arbitrary SQLite cells.
/// The staged marker must be exactly the sole version-14 row and checksum.
pub(super) fn fresh_current(connection: &Connection) -> rusqlite::Result<bool> {
    if !connection
        .prepare(
            "select 1 from sqlite_schema where type='table' and name='local_cli_schema_migration'",
        )?
        .exists([])?
    {
        return Ok(false);
    }
    let count: i64 = connection.query_row(
        "select count(*) from local_cli_schema_migration",
        [],
        |row| row.get(0),
    )?;
    Ok(count == 1 && connection.prepare(
        "select 1 from local_cli_schema_migration where singleton=1 and typeof(version)='integer' and version=? and typeof(checksum)='text' and checksum=?"
    )?.exists(params![VERSION, checksum(VERSION)])?)
}

fn insert_current_marker(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    transaction.execute(
        "insert into local_cli_schema_migration (singleton, version, checksum) values (1, ?, ?)",
        params![VERSION, checksum(VERSION)],
    )?;
    Ok(())
}

/// Fresh recovery-stage entry only. Never rebuild historical authority or
/// regroup reviews here; a preexisting marker is not a new staged database.
pub(super) fn fresh(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    if transaction
        .prepare("select 1 from sqlite_schema where name = 'local_cli_schema_migration'")?
        .exists([])?
    {
        return Err(rusqlite::Error::InvalidQuery);
    }
    transaction.execute(sql::MARKER, [])?;
    insert_current_marker(transaction)?;
    ensure_current_tables(transaction)
}

fn ensure_current_tables(transaction: &Transaction<'_>) -> rusqlite::Result<()> {
    execute(
        transaction,
        &[
            sql::OBSERVATION,
            sql::GRANT,
            sql::AUTHORITY,
            "insert or ignore into local_cli_authority (singleton, revision) values (1, 0)",
        ],
    )?;
    commands(transaction)?;
    mcp_catalog(transaction)?;
    provider_catalog(transaction)?;
    transaction.execute(sql::CAPABILITY, [])?;
    context(transaction)?;
    Ok(())
}

#[cfg(test)]
#[path = "sqlite_store_local_cli_schema_tests.rs"]
mod tests;
