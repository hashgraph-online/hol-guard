//! Remaining structural Bash, workspace, and workflow schema phases.
//! No shell execution, workspace read, policy decision, or authority grant.
//! The dedicated bootstrap transaction owns rollback and publication.

use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_wfcap_error::WfError;
use crate::sqlite_store_command_activity_schema::{
    execute, phase, record, validate_declared_objects,
};
use rusqlite::{Connection, OptionalExtension, Transaction};

#[path = "sqlite_store_workspace_workflow_schema_sql.rs"]
mod sql;

pub(super) fn bash(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(transaction, "bash_operation_schema_v1", |connection| {
        execute(connection, sql::BASH)?;
        validate_declared_objects(connection, sql::BASH, "Bash operation ", false)?;
        for version in [30, 31, 32] {
            record(connection, version, now)?;
        }
        Ok(())
    })
}

// The historical verification indexes additionally compare case-sensitive
// literal data; preserve exact quoted state spelling, not merely DDL shape.
fn canonical_index(value: &str) -> String {
    let compact = value
        .split(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    compact
        .split('\'')
        .enumerate()
        .map(|(index, part)| {
            if index % 2 == 0 {
                part.to_lowercase()
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("'")
}

fn verification_index_matches(
    connection: &Connection,
    name: &str,
    declaration: &str,
) -> StoreResult<bool> {
    let actual: Option<String> = connection
        .query_row(
            "select sql from sqlite_schema where type='index' and name=?",
            [name],
            |row| row.get(0),
        )
        .optional()?;
    Ok(actual.is_some_and(|value| {
        canonical_index(&value) == canonical_index(&declaration.replacen(" IF NOT EXISTS", "", 1))
    }))
}

pub(super) fn workspace_is_current(connection: &Connection) -> StoreResult<bool> {
    Ok(verification_index_matches(
        connection,
        "workspace_assessment_verify_newest",
        sql::WORKSPACE[sql::WORKSPACE.len() - 1],
    )? && verification_index_matches(
        connection,
        "workspace_fix_proposals_verify_eligible",
        sql::FIX[sql::FIX.len() - 1],
    )?)
}

pub(super) fn workspace_assessment(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(
        transaction,
        "workspace_assessment_schema_v1",
        |connection| {
            execute(connection, sql::WORKSPACE)?;
            validate_declared_objects(connection, sql::WORKSPACE, "workspace assessment ", true)?;
            if !verification_index_matches(
                connection,
                "workspace_assessment_verify_newest",
                sql::WORKSPACE[sql::WORKSPACE.len() - 1],
            )? {
                return Err(StoreError::Runtime(
                    "incompatible workspace assessment verification index".into(),
                ));
            }
            record(connection, 33, now)
        },
    )
}

pub(super) fn workspace_fixes(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(
        transaction,
        "workspace_fix_proposal_schema_v1",
        |connection| {
            execute(connection, sql::FIX)?;
            validate_declared_objects(connection, sql::FIX, "workspace fix proposal ", false)?;
            if !verification_index_matches(
                connection,
                "workspace_fix_proposals_verify_eligible",
                sql::FIX[sql::FIX.len() - 1],
            )? {
                return Err(StoreError::Runtime(
                    "incompatible workspace fix proposal verification index".into(),
                ));
            }
            record(connection, 34, now)
        },
    )
}

/// Reuse the existing native owner rather than copy workflow authority DDL
/// or its retired-index migration. Its validation failure must roll back
/// the dedicated outer bootstrap transaction, never announce current schema.
pub(super) fn workflow(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    crate::guard_store_wfcap_schema::ensure_schema(transaction, now).map_err(|error| match error {
        WfError::Store(error) => error,
        WfError::Runtime(message) | WfError::Capability(message) => StoreError::Runtime(message),
    })
}

#[cfg(test)]
#[path = "sqlite_store_workspace_workflow_schema_tests.rs"]
mod tests;
