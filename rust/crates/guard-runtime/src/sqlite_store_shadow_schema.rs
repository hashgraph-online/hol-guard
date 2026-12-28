//! Standalone command-shadow schema migration, preserving exact historical
//! profiles, external dependency refusal and ordered data copy. This code
//! never evaluates a command or publishes shadow evidence.

use std::collections::{BTreeMap, BTreeSet};

use crate::guard_store_db::{StoreError, StoreResult};
use crate::sqlite_store_command_activity_schema::{execute, phase, record};
use rusqlite::{Connection, OptionalExtension, Transaction};

#[path = "sqlite_store_shadow_schema_sql.rs"]
mod sql;

const EVALUATIONS: &str = "command_activity_shadow_evaluations";
const COHORTS: &str = "command_activity_shadow_cohorts";
const OWNED: [&str; 2] = [EVALUATIONS, COHORTS];

fn fault(message: &'static str) -> StoreError {
    StoreError::Runtime(message.into())
}

fn canonical(value: &str) -> String {
    value
        .to_lowercase()
        .split(|c: char| c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn identity(statement: &str) -> StoreResult<(String, String)> {
    let canonical = canonical(statement);
    let mut words = canonical.split(' ');
    if words.next() != Some("create") {
        return Err(fault("unrecognized command shadow schema statement"));
    }
    let kind = words
        .next()
        .ok_or_else(|| fault("unrecognized command shadow schema statement"))?;
    if !matches!(kind, "table" | "index" | "trigger") {
        return Err(fault("unrecognized command shadow schema statement"));
    }
    let mut name = words
        .next()
        .ok_or_else(|| fault("unrecognized command shadow schema statement"))?;
    if name == "if" {
        if words.next() != Some("not") || words.next() != Some("exists") {
            return Err(fault("unrecognized command shadow schema statement"));
        }
        name = words
            .next()
            .ok_or_else(|| fault("unrecognized command shadow schema statement"))?;
    }
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(fault("unrecognized command shadow schema statement"));
    }
    Ok((kind.into(), name.into()))
}

type Shape = BTreeMap<String, String>;

fn expected(statements: &[&str]) -> StoreResult<Shape> {
    statements
        .iter()
        .map(|statement| {
            let (_, name) = identity(statement)?;
            Ok((name, canonical(statement).replacen(" if not exists", "", 1)))
        })
        .collect()
}

fn read_schema(connection: &Connection, names: &BTreeSet<&str>) -> StoreResult<Shape> {
    let mut query = connection.prepare("select name, sql, type, tbl_name from sqlite_master")?;
    let mut rows = query.query([])?;
    let mut result = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let kind: String = row.get(2)?;
        let table: String = row.get(3)?;
        let sql: Option<String> = row.get(1)?;
        if names.contains(name.as_str())
            || (matches!(kind.as_str(), "index" | "trigger")
                && OWNED.contains(&table.as_str())
                && sql.is_some())
        {
            result.insert(name, canonical(sql.as_deref().unwrap_or("None")));
        }
    }
    Ok(result)
}

fn reject_external_foreign_keys(connection: &Connection) -> StoreResult<()> {
    let mut query = connection.prepare(
        "select name from sqlite_master where type='table' and name not in (?, ?) order by name",
    )?;
    let mut tables = query.query(OWNED)?;
    while let Some(row) = tables.next()? {
        let name: String = row.get(0)?;
        let mut keys = connection.prepare("select \"table\" from pragma_foreign_key_list(?)")?;
        let mut keys = keys.query([name])?;
        while let Some(row) = keys.next()? {
            let table: String = row.get(0)?;
            if OWNED.contains(&table.to_lowercase().replace('ſ', "s").as_str()) {
                return Err(fault("incompatible command shadow external foreign key"));
            }
        }
    }
    Ok(())
}

// The Python expression uses ASCII identifier boundaries with IGNORECASE.
// Include its four Unicode ASCII-case equivalents rather than accepting a
// missed dependency under a differently spelled identifier.
fn owned_identifier(sql: &str) -> bool {
    let folded = sql
        .replace(['ı', 'İ'], "i")
        .replace('ſ', "s")
        .replace('K', "k");
    let identifier = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    OWNED.into_iter().any(|name| {
        folded.match_indices(name).any(|(start, _)| {
            let end = start + name.len();
            (start == 0 || !identifier(folded.as_bytes()[start - 1]))
                && (end == folded.len() || !identifier(folded.as_bytes()[end]))
        })
    })
}

fn reject_external_sql_dependencies(
    connection: &Connection,
    allowed: &[&Shape],
) -> StoreResult<()> {
    let mut query = connection.prepare(
        "select name, sql from sqlite_master where sql is not null and (
          type = 'view'
          or (type = 'trigger' and lower(tbl_name) not in (?, ?))
          or (type = 'table' and (
            instr(lower(sql), 'create virtual table') > 0
            or name in (select name from pragma_table_list where schema='main' and type='virtual')
          ))
        ) order by type, name",
    )?;
    let mut rows = query.query(OWNED)?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let sql = canonical(&row.get::<_, String>(1)?);
        if owned_identifier(&sql) && !allowed.iter().any(|shape| shape.get(&name) == Some(&sql)) {
            return Err(fault(
                "incompatible command shadow external schema dependency",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
fn upgrade(connection: &Connection, source: &[&str], suffix: &'static str) -> StoreResult<()> {
    for statement in source {
        let (kind, name) = identity(statement)?;
        if kind != "table" {
            connection.execute(&format!("drop {kind} {name}"), [])?;
        }
    }
    connection.execute(
        &format!("alter table {COHORTS} rename to {COHORTS}_{suffix}"),
        [],
    )?;
    connection.execute(
        &format!("alter table {EVALUATIONS} rename to {EVALUATIONS}_{suffix}"),
        [],
    )?;
    execute(connection, sql::CURRENT)?;
    connection.execute(
        &format!(
            "insert into {EVALUATIONS} (
          activity_id, occurred_at, authoritative_action, current_action,
          current_disposition, proposed_action, proposed_disposition, comparison,
          proposal_version, evaluator_schema_version, control_generation,
          sample_basis_points, schema_version
        )
        select activity_id, occurred_at, authoritative_action, current_action,
          current_disposition, proposed_action, proposed_disposition, comparison,
          proposal_version, evaluator_schema_version, control_generation,
          sample_basis_points, schema_version
        from {EVALUATIONS}_{suffix}"
        ),
        [],
    )?;
    connection.execute(
        &format!(
            "insert into {COHORTS} (activity_id, ordinal, cohort)
         select activity_id, ordinal, cohort from {COHORTS}_{suffix} order by activity_id, ordinal"
        ),
        [],
    )?;
    connection.execute(&format!("drop table {COHORTS}_{suffix}"), [])?;
    connection.execute(&format!("drop table {EVALUATIONS}_{suffix}"), [])?;
    Ok(())
}

fn validate_table(
    connection: &Connection,
    table: &str,
    expected_columns: &[&str],
    expected_key: &[&str],
) -> StoreResult<()> {
    let mut query = connection.prepare("select name, pk from pragma_table_info(?) order by cid")?;
    let mut rows = query.query([table])?;
    let mut columns = Vec::new();
    let mut primary_key = Vec::new();
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let rank: i64 = row.get(1)?;
        if rank > 0 {
            primary_key.push((rank, name.clone()));
        }
        columns.push(name);
    }
    if columns
        .iter()
        .map(String::as_str)
        .ne(expected_columns.iter().copied())
    {
        return Err(fault("incompatible command shadow schema columns"));
    }
    primary_key.sort_unstable_by_key(|(rank, _)| *rank);
    if primary_key
        .iter()
        .map(|(_, name)| name.as_str())
        .ne(expected_key.iter().copied())
    {
        return Err(fault("incompatible command shadow primary key"));
    }
    Ok(())
}

fn validate(connection: &Connection, current: &Shape) -> StoreResult<()> {
    if read_schema(connection, &current.keys().map(String::as_str).collect())? != *current {
        return Err(fault("incompatible command shadow schema objects"));
    }
    validate_table(
        connection,
        EVALUATIONS,
        &[
            "activity_id",
            "occurred_at",
            "authoritative_action",
            "current_action",
            "current_disposition",
            "proposed_action",
            "proposed_disposition",
            "comparison",
            "proposal_version",
            "evaluator_schema_version",
            "control_generation",
            "sample_basis_points",
            "schema_version",
        ],
        &["activity_id"],
    )?;
    validate_table(
        connection,
        COHORTS,
        &["activity_id", "ordinal", "cohort"],
        &["activity_id", "ordinal"],
    )
}

#[cfg(test)]
pub(super) fn migrate(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(transaction, "command_shadow_schema_v18", |connection| {
        let current = expected(sql::CURRENT)?;
        let previous = expected(sql::PREVIOUS)?;
        let initial = expected(sql::INITIAL)?;
        let legacy = expected(sql::LEGACY)?;
        let allowed = [&current, &previous, &initial, &legacy];
        let names = allowed
            .iter()
            .flat_map(|shape| shape.keys().map(String::as_str))
            .collect();
        let actual = read_schema(connection, &names)?;
        reject_external_foreign_keys(connection)?;
        reject_external_sql_dependencies(connection, &allowed)?;
        if actual == legacy {
            upgrade(connection, sql::LEGACY, "v15")?;
        } else if actual == previous {
            upgrade(connection, sql::PREVIOUS, "v17")?;
        } else if actual == initial {
            upgrade(connection, sql::INITIAL, "initial_v18")?;
        } else if !actual.is_empty() && actual != current {
            return Err(fault("incompatible command shadow schema objects"));
        } else if actual.is_empty() {
            execute(connection, sql::CURRENT)?;
        }
        finalize(connection, &current, now)
    })
}

/// Fresh recovery never accepts a historical shadow table or copies rows.
/// Retain current object/column checks and both external dependency floors.
pub(super) fn migrate_fresh(transaction: &Transaction<'_>, now: &str) -> StoreResult<()> {
    phase(transaction, "command_shadow_schema_v18", |connection| {
        let current = expected(sql::CURRENT)?;
        let names = current.keys().map(String::as_str).collect();
        if !read_schema(connection, &names)?.is_empty() {
            return Err(fault("incompatible command shadow schema objects"));
        }
        reject_external_foreign_keys(connection)?;
        reject_external_sql_dependencies(connection, &[&current])?;
        execute(connection, sql::CURRENT)?;
        finalize(connection, &current, now)
    })
}

fn finalize(connection: &Connection, current: &Shape, now: &str) -> StoreResult<()> {
    validate(connection, current)?;
    for version in [15, 17, 18] {
        record(connection, version, now)?;
    }
    let recorded: Option<String> = connection
        .query_row(
            "select applied_at from schema_migrations where version=18",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if recorded.is_none_or(|value| value.is_empty()) {
        return Err(fault("command_shadow_migration_not_recorded"));
    }
    Ok(())
}

#[cfg(test)]
#[path = "sqlite_store_shadow_schema_tests.rs"]
mod tests;
