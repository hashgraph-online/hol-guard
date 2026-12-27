//! `ensure_native_schema`: the native schema chain for the tables the native
//! store owns outright (BP-T040).
//!
//! One op brings the browser session and provider integration tables in line
//! with their declarations, so they exist before any caller reads them. It
//! runs as a routed store write and when the daemon starts. Each step is
//! idempotent, records no
//! `schema_migrations` row (so it never collides with a version number of the
//! Python chain) and checks the stored objects against its declaration; a
//! mismatch fails the whole op and leaves the store as it was.
//!
//! The daemon runs the chain once when it starts, off its ready path, on the
//! store the Guard home already has. The stores still run their own step
//! before a write, so a store the chain has not seen (a hook lane on a fresh
//! home) keeps working.

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde_json::{json, Value};

use crate::browser_session_schema::ensure_browser_session_schema;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::provider_integration_compared::ensure_provider_compared_schema;
use crate::provider_integration_noise::ensure_provider_noise_schema;
use crate::provider_integration_queue::ensure_lookup_queue_schema;
use crate::provider_integration_quiet::ensure_provider_quiet_schema;
use crate::provider_integration_store::ensure_provider_integration_schema;

pub(crate) const METHOD: &str = "ensure_native_schema";
const STORE_FILE_NAME: &str = "guard.db";
const SAVEPOINT: &str = "native_schema_chain";

type Step = fn(&Connection) -> Result<(), String>;

/// The chain, in the order it runs. A step's name is what the op reports.
pub(crate) const STEPS: [(&str, Step); 6] = [
    ("browser_sessions", |connection| {
        ensure_browser_session_schema(connection).map_err(|error| error.to_string())
    }),
    ("provider_integrations", |connection| {
        ensure_provider_integration_schema(connection).map_err(|error| error.to_string())
    }),
    ("provider_lookup_queue", |connection| {
        ensure_lookup_queue_schema(connection).map_err(|error| error.to_string())?;
        check_table(connection, &QUEUE_TABLE)
    }),
    ("provider_quiet", |connection| {
        ensure_provider_quiet_schema(connection).map_err(|error| error.to_string())?;
        check_table(connection, &QUIET_TABLE)
    }),
    ("provider_noise", |connection| {
        ensure_provider_noise_schema(connection).map_err(|error| error.to_string())?;
        check_table(connection, &NOISE_TABLE)?;
        check_table(connection, &QUIET_TABLE)
    }),
    ("provider_compared", |connection| {
        ensure_provider_compared_schema(connection).map_err(|error| error.to_string())?;
        check_table(connection, &COMPARED_TABLE)
    }),
];

/// A table whose own step only creates it when absent: the columns its
/// readers name and its primary key, in key order.
pub(crate) struct DeclaredTable {
    name: &'static str,
    columns: &'static [&'static str],
    key: &'static [&'static str],
}

const QUEUE_TABLE: DeclaredTable = DeclaredTable {
    name: "pending_provider_lookups",
    columns: &[
        "provider_id",
        "capability",
        "subject_digest",
        "origin",
        "requested_at_ms",
        "script_hashes",
    ],
    key: &["provider_id", "capability", "subject_digest"],
};

const QUIET_TABLE: DeclaredTable = DeclaredTable {
    name: "quieted_provider_reasons",
    columns: &["provider_id", "reason_code", "quieted", "since_ms"],
    key: &["provider_id", "reason_code"],
};

const NOISE_TABLE: DeclaredTable = DeclaredTable {
    name: "recent_provider_effects",
    columns: &[
        "provider_id",
        "capability",
        "subject_digest",
        "revision",
        "effect",
        "reason_codes",
        "at_ms",
        "allowed_at_ms",
    ],
    key: &["provider_id", "capability", "subject_digest", "revision"],
};

const COMPARED_TABLE: DeclaredTable = DeclaredTable {
    name: "compared_provider_answers",
    columns: &[
        "provider_id",
        "capability",
        "subject_digest",
        "revision",
        "warned",
        "guard_stopped",
        "at_ms",
    ],
    key: &["provider_id", "capability", "subject_digest"],
};

/// A table that already existed in another shape survives `create table if
/// not exists`, so check that every declared column is there and that the
/// primary key is the declared one.
fn check_table(connection: &Connection, table: &DeclaredTable) -> Result<(), String> {
    let mismatch = || format!("table:{}", table.name);
    let mut statement = connection
        .prepare("select name, pk from pragma_table_info(?1)")
        .map_err(|error| error.to_string())?;
    let rows = statement
        .query_map([table.name], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|error| error.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    if !table
        .columns
        .iter()
        .all(|column| rows.iter().any(|(name, _)| name == column))
    {
        return Err(mismatch());
    }
    let mut key: Vec<_> = rows.iter().filter(|(_, pk)| *pk > 0).collect();
    key.sort_by_key(|(_, pk)| *pk);
    let key: Vec<&str> = key.iter().map(|(name, _)| name.as_str()).collect();
    if key != table.key {
        return Err(mismatch());
    }
    Ok(())
}

pub(crate) fn handles(method: &str) -> bool {
    method == METHOD
}

/// `{"steps": [name, ...]}`: every step ran and every owned object matches.
/// The whole chain runs in one savepoint, so a step that fails after an
/// earlier step (or its own first statements) changed the store leaves the
/// store as it was.
pub(crate) fn dispatch(connection: &Connection) -> StoreResult<Value> {
    connection.execute_batch(&format!("savepoint {SAVEPOINT}"))?;
    let outcome = run_steps(connection);
    if outcome.is_err() {
        let _ = connection.execute_batch(&format!("rollback to {SAVEPOINT}"));
    }
    connection.execute_batch(&format!("release {SAVEPOINT}"))?;
    outcome
}

fn run_steps(connection: &Connection) -> StoreResult<Value> {
    let mut ran = Vec::with_capacity(STEPS.len());
    for (name, step) in STEPS {
        step(connection).map_err(|error| {
            StoreError::Runtime(format!("native_schema_step_failed:{name}:{error}"))
        })?;
        ran.push(name);
    }
    Ok(json!({ "steps": ran }))
}

/// Run the chain on the store of `guard_home` in one immediate transaction,
/// under a shared hold of the storage gate so store recovery never moves the
/// files while this runs. A missing store is left alone: the Python chain
/// creates it, and its first native write runs that store's own step.
/// Returns whether the chain committed.
pub(crate) fn ensure_store_file(guard_home: &Path, busy_timeout: Duration) -> bool {
    let store_path = guard_home.join(STORE_FILE_NAME);
    if !store_path.is_file() {
        return false;
    }
    let Ok(_gate) = hold_storage_gate(guard_home, busy_timeout) else {
        return false;
    };
    if !store_path.is_file() {
        return false;
    }
    let Ok(mut connection) = Connection::open_with_flags(
        &store_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return false;
    };
    if connection.busy_timeout(busy_timeout).is_err() {
        return false;
    }
    let Ok(transaction) = connection.transaction_with_behavior(TransactionBehavior::Immediate)
    else {
        return false;
    };
    dispatch(&transaction).is_ok() && transaction.commit().is_ok()
}

#[cfg(test)]
#[path = "guard_store_native_schema_tests.rs"]
mod tests;
