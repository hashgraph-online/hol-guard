//! Small records about what the person was already told, in Guard's store.

use rusqlite::{params, Connection, OptionalExtension};
use serde::{de::DeserializeOwned, Serialize};

const CREATE: &str = "create table if not exists browser_notice_state (
        name text primary key,
        value_json text not null
    )";

/// The record called `name`. One that is missing or cannot be read is the empty one.
pub(crate) fn read<T: DeserializeOwned + Default>(
    connection: &Connection,
    name: &str,
) -> rusqlite::Result<T> {
    connection.execute_batch(CREATE)?;
    let stored: Option<String> = connection
        .query_row(
            "select value_json from browser_notice_state where name = ?1",
            params![name],
            |row| row.get(0),
        )
        .optional()?;
    Ok(stored
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default())
}

pub(crate) fn write<T: Serialize>(
    connection: &Connection,
    name: &str,
    value: &T,
) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE)?;
    let value = serde_json::to_string(value)
        .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
    connection.execute(
        "insert into browser_notice_state (name, value_json) values (?1, ?2) \
         on conflict (name) do update set value_json = excluded.value_json",
        params![name, value],
    )?;
    Ok(())
}
