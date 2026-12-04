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
use crate::provider_integration_noise::ensure_provider_noise_schema;
use crate::provider_integration_queue::ensure_lookup_queue_schema;
use crate::provider_integration_quiet::ensure_provider_quiet_schema;
use crate::provider_integration_store::ensure_provider_integration_schema;

pub(crate) const METHOD: &str = "ensure_native_schema";

type Step = fn(&Connection) -> Result<(), String>;

/// The chain, in the order it runs. A step's name is what the op reports.
pub(crate) const STEPS: [(&str, Step); 5] = [
    ("browser_sessions", |connection| {
        ensure_browser_session_schema(connection).map_err(|error| error.to_string())
    }),
    ("provider_integrations", |connection| {
        ensure_provider_integration_schema(connection).map_err(|error| error.to_string())
    }),
    ("provider_lookup_queue", |connection| {
        ensure_lookup_queue_schema(connection).map_err(|error| error.to_string())
    }),
    ("provider_quiet", |connection| {
        ensure_provider_quiet_schema(connection).map_err(|error| error.to_string())
    }),
    ("provider_noise", |connection| {
        ensure_provider_noise_schema(connection).map_err(|error| error.to_string())
    }),
];

pub(crate) fn handles(method: &str) -> bool {
    method == METHOD
}

/// `{"steps": [name, ...]}`: every step ran and every owned object matches.
pub(crate) fn dispatch(connection: &Connection) -> StoreResult<Value> {
    let mut ran = Vec::with_capacity(STEPS.len());
    for (name, step) in STEPS {
        step(connection).map_err(|error| {
            StoreError::Runtime(format!("native_schema_step_failed:{name}:{error}"))
        })?;
        ran.push(name);
    }
    Ok(json!({ "steps": ran }))
}

/// Run the chain on `store_path` in one immediate transaction. A missing
/// store is left alone: the Python chain creates it, and its first native
/// write runs that store's own step. Returns whether the chain committed.
pub(crate) fn ensure_store_file(store_path: &Path, busy_timeout: Duration) -> bool {
    if !store_path.is_file() {
        return false;
    }
    let Ok(mut connection) = Connection::open_with_flags(
        store_path,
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
