//! Test-only bridge for the legacy v13 -> v14 connector regroup phase.
//!
//! The existing pure native dispatcher owns grouping decisions. This phase
//! selects the historical SQLite rows and applies only group changes, after
//! every batch has answered. The caller owns the enclosing schema transaction.
//! Readiness must be established by the selected bootstrap owner; this test
//! adapter cannot discover a runtime, read keys, or provision any authority.
//! Budgets and malformed-cell differences require full parity review before
//! any production integration.

use std::collections::BTreeSet;

use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, Transaction};
use serde_json::{json, Value};

use crate::guard_store_db::{StoreError, StoreResult};

const REVIEW_BATCH: usize = 200;
const MAX_ROWS: usize = 20_000;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_MATCH_BYTES: usize = 64 * 1024 * 1024;
const RISK: [&str; 3] = [
    "HOL Guard requires review because this command could not be confirmed read-only. Splitting it into simpler commands can let the read-only parts run without review.",
    "HOL Guard requires review because this command could not be confirmed read-only.",
    "HOL Guard's workspace sandbox cannot run this program, so it was not started there.",
];

const REVIEWS: &str =
    "select request_id, raw_command_text, queue_group_id, workspace from approval_requests
    where status = 'pending' and raw_command_text is not null
    and length(raw_command_text) <= ? and workspace is not null and workspace != ''
    and risk_summary in (?, ?, ?) order by created_at, request_id";
const OBSERVATIONS: &str = "select cli_id, identity_hash, name, source_path from local_cli_observation
    where kind = 'executable' and surface = 'cli' and interpreter_name is null and example_label = name";
const DECIDED: &str =
    "select cli_id, identity_hash from local_cli_grant where state in ('allowed', 'blocked')";

type Rows = Vec<Vec<Value>>;

fn has_columns(connection: &Connection, table: &str, names: &[&str]) -> rusqlite::Result<bool> {
    for name in names {
        if !connection
            .prepare("select 1 from pragma_table_info(?1) where name = ?2")?
            .exists([table, name])?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// This first proof accepts only the historical documented TEXT/NULL domain.
/// Invalid UTF-8 is a SQLite decoding error, as in Python's fetchall.
/// Non-text cells cannot be normalised or silently converted to strings.
fn read_rows(
    connection: &Connection,
    sql: &str,
    bindings: impl rusqlite::Params,
    width: usize,
    bytes: &mut usize,
) -> StoreResult<Option<Rows>> {
    let mut statement = connection.prepare(sql)?;
    let mut cursor = statement.query(bindings)?;
    let mut result = Vec::new();
    while let Some(row) = cursor.next()? {
        if result.len() == MAX_ROWS {
            return Ok(None);
        }
        let mut fields = Vec::with_capacity(width);
        for i in 0..width {
            match row.get_ref(i)? {
                ValueRef::Null => fields.push(Value::Null),
                ValueRef::Text(raw) => {
                    *bytes = bytes.saturating_add(raw.len());
                    if *bytes > MAX_BYTES {
                        return Ok(None);
                    }
                    let text = std::str::from_utf8(raw).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            i,
                            rusqlite::types::Type::Text,
                            Box::new(error),
                        )
                    })?;
                    fields.push(Value::String(text.to_owned()));
                }
                _ => return Err(StoreError::Invalid("legacy_connector_regroup_cell")),
            }
        }
        result.push(fields);
    }
    Ok(Some(result))
}

fn plan_and_apply(
    transaction: &Transaction<'_>,
    verifier_ready: bool,
    mut answer: impl FnMut(&Value) -> Option<Value>,
) -> StoreResult<usize> {
    if !has_columns(
        transaction,
        "approval_requests",
        &[
            "request_id",
            "status",
            "risk_summary",
            "raw_command_text",
            "queue_group_id",
        ],
    )? || !has_columns(
        transaction,
        "local_cli_observation",
        &["cli_id", "identity_hash", "name", "kind", "surface"],
    )? {
        return Ok(0);
    }
    let mut bytes = 0;
    let Some(reviews) = read_rows(
        transaction,
        REVIEWS,
        params![4096, RISK[0], RISK[1], RISK[2]],
        4,
        &mut bytes,
    )?
    else {
        return Ok(0);
    };
    if reviews.is_empty() {
        return Ok(0);
    }
    let Some(observations) = read_rows(transaction, OBSERVATIONS, [], 4, &mut bytes)? else {
        return Ok(0);
    };
    let decided = if has_columns(
        transaction,
        "local_cli_grant",
        &["cli_id", "identity_hash", "state"],
    )? {
        let Some(rows) = read_rows(transaction, DECIDED, [], 2, &mut bytes)? else {
            return Ok(0);
        };
        rows
    } else {
        Vec::new()
    };
    if !verifier_ready {
        return Ok(0);
    }
    // Bound the original name-substring scan, without replacing it with a
    // different match grammar. A budget outcome leaves all groups unchanged.
    let command_bytes = reviews.iter().fold(0usize, |sum, row| {
        sum.saturating_add(row[1].as_str().map_or(1, |text| text.len().max(1)))
    });
    if command_bytes.saturating_mul(observations.len()) > MAX_MATCH_BYTES {
        return Ok(0);
    }
    let mut planned: Vec<(Option<String>, String)> = Vec::new();
    for batch in reviews.chunks(REVIEW_BATCH) {
        let named: Vec<_> = observations
            .iter()
            .filter(|row| {
                row[2].as_str().is_some_and(|name| {
                    !name.is_empty()
                        && batch.iter().any(|review| {
                            review[1]
                                .as_str()
                                .is_some_and(|command| command.contains(name))
                        })
                })
            })
            .collect();
        let identities: BTreeSet<_> = named
            .iter()
            .map(|row| (row[0].as_str(), row[1].as_str()))
            .collect();
        let decided: Vec<_> = decided
            .iter()
            .filter(|row| identities.contains(&(row[0].as_str(), row[1].as_str())))
            .collect();
        let request = json!({"reviews": batch, "observations": named, "decided": decided});
        if serde_json::to_vec(&request)
            .map_err(|_| StoreError::Invalid("legacy_connector_regroup_json"))?
            .len()
            > MAX_BATCH_BYTES
        {
            return Ok(0);
        }
        let Some(response) = answer(&request) else {
            return Ok(0);
        };
        let Some(moves) = response.get("moves").and_then(Value::as_array) else {
            return Ok(0);
        };
        for move_ in moves {
            let Some(pair) = move_.as_array().filter(|pair| pair.len() == 2) else {
                return Ok(0);
            };
            let Some(target) = pair[1]
                .as_str()
                .filter(|target| target.starts_with("connector:"))
            else {
                return Ok(0);
            };
            // A selected request id is either TEXT or NULL in this proof.
            // The trusted in-process dispatcher echoes exactly a selected id.
            if !pair[0].is_null() && !pair[0].is_string() {
                return Ok(0);
            }
            if !batch.iter().any(|row| row[0] == pair[0]) {
                return Ok(0);
            }
            planned.push((pair[0].as_str().map(str::to_owned), target.to_owned()));
            if planned.len() > reviews.len() {
                return Ok(0);
            }
        }
    }
    for (request_id, target) in &planned {
        transaction.execute(
            "update approval_requests set queue_group_id = ? where request_id = ?",
            params![target, request_id],
        )?;
    }
    Ok(planned.len())
}

fn run_with(
    transaction: &Transaction<'_>,
    verifier_ready: bool,
    answer: impl FnMut(&Value) -> Option<Value>,
) -> StoreResult<usize> {
    transaction.execute_batch("savepoint connector_regroup")?;
    match plan_and_apply(transaction, verifier_ready, answer) {
        Ok(moved) => {
            transaction.execute_batch("release savepoint connector_regroup")?;
            Ok(moved)
        }
        Err(error) => {
            transaction.execute_batch(
                "rollback to savepoint connector_regroup; release savepoint connector_regroup",
            )?;
            if matches!(&error, StoreError::Sqlite(_)) {
                // The historical v14 migration ignores SQLite errors only
                // after its savepoint has successfully rolled back.
                Ok(0)
            } else {
                Err(error)
            }
        }
    }
}

pub(super) fn regroup(transaction: &Transaction<'_>, verifier_ready: bool) -> StoreResult<usize> {
    run_with(transaction, verifier_ready, |request| {
        crate::connector_regroup::dispatch(request).ok()
    })
}

#[cfg(test)]
#[path = "sqlite_store_local_cli_regroup_tests.rs"]
mod tests;
