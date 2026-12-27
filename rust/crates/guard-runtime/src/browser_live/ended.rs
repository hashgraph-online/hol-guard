//! When a browser session ended (BPN-T098).
//!
//! The recorder writes a call a moment after it happened, so a call of a session that has ended
//! since can still be waiting. `browser_session_ended` says when each session ended. A call from
//! before then is still counted in the history, but it does not put the session back on the strip.

use rusqlite::{params, Connection, OptionalExtension};

/// How long an end is kept. The recorder is never this far behind.
const KEPT_MS: i64 = 60 * 60 * 1_000;

pub(super) const CREATE: &str = "create table if not exists browser_session_ended (
    session_key text primary key,
    at_ms integer not null
);";

/// Notes that the session `key` ended at `at_ms`.
pub(crate) fn note(connection: &Connection, key: &str, at_ms: i64) -> rusqlite::Result<()> {
    connection.execute_batch(CREATE)?;
    connection.execute(
        "delete from browser_session_ended where at_ms < ?1",
        params![at_ms - KEPT_MS],
    )?;
    connection.execute(
        "insert into browser_session_ended (session_key, at_ms) values (?1, ?2) \
         on conflict (session_key) do update set at_ms = max(at_ms, excluded.at_ms)",
        params![key, at_ms],
    )?;
    Ok(())
}

/// Whether the session `key` ended after a call that happened at `at_ms`.
pub(super) fn since(connection: &Connection, key: &str, at_ms: i64) -> rusqlite::Result<bool> {
    if !super::has_table(connection, "browser_session_ended")? {
        return Ok(false);
    }
    let ended: Option<i64> = connection
        .query_row(
            "select at_ms from browser_session_ended where session_key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?;
    Ok(ended.is_some_and(|ended| at_ms <= ended))
}
