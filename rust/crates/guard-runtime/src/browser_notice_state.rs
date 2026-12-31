//! Small records about what the person was already told, in the `sync_state` table of Guard's store.

use rusqlite::Connection;
use serde::{de::DeserializeOwned, Serialize};

use crate::sync_state_ledger::{read_payload, write_payload};

fn key(name: &str) -> String {
    format!("browser_notice:{name}")
}

/// The record called `name`. One that is missing or cannot be understood is the empty one.
pub(crate) fn read<T: DeserializeOwned + Default>(
    connection: &Connection,
    name: &str,
) -> rusqlite::Result<T> {
    let stored =
        read_payload(connection, &key(name)).map_err(|()| rusqlite::Error::InvalidQuery)?;
    Ok(stored
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default())
}

pub(crate) fn write<T: Serialize>(
    connection: &Connection,
    name: &str,
    value: &T,
) -> rusqlite::Result<()> {
    let value = serde_json::to_value(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    let now = crate::daemon_edge::standalone::now_iso();
    write_payload(connection, &key(name), &value, &now).map_err(|()| rusqlite::Error::InvalidQuery)
}

/// The table every store has, for the tests that make a store of their own.
#[cfg(test)]
pub(crate) fn create_for_test(connection: &Connection) {
    connection
        .execute_batch(
            "create table if not exists sync_state (state_key text primary key, \
             payload_json text not null, updated_at text not null)",
        )
        .expect("table");
}
