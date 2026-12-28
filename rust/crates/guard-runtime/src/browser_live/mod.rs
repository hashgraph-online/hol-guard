//! Live browser sessions: what each agent session does in a browser, how often it asks, and
//! whether the user paused or stopped it (BPN-T068..T071).
//!
//! | Module    | Keeps                                                                       |
//! | --------- | --------------------------------------------------------------------------- |
//! | `relay`   | the stop the protocol relay asks about while a driver is connected           |
//! | `ledger`  | one row per browser ask, on the MCP route and the hook route                |
//! | `control` | whether a session is running, paused or stopped                             |
//! | `strip`   | the browser kind, the read list and the last actions of a session           |
//! | `history` | what each session did, for 30 days after it ends                             |
//! | `routes`  | which browser routes Guard has answered a call from, and how often         |
//! | `words`   | the fixed words a call is recorded under                                    |
//! | `queue`   | the one thread that writes them, and when                                 |
//! | `call`    | the facts of one browser call the other modules record                      |
//! | `hook`    | the stop, the cap and the records for calls the agent's hook reports         |
//!
//! The rows live in Guard's store because three processes read them: the daemon that decides a
//! call, the relay that holds the browser connection, and the command line that stops it. A row
//! names a site by its origin and a step by a fixed word. No page text, typed text, path or tool
//! argument is stored; a call is told apart from another by digest.
//!
//! A session is named by the digest a `session-site` grant names it by. One harness session can
//! have two: the one its hook payload names, and one per relay process. The pairs a session
//! handoff leaves (`relay_session_handoff.rs`) join them, and [`aliases`] follows those joins, so
//! a stop on either name stops both. A pair expires, so a change of state also keeps the join in
//! the rows it writes: a continue then releases every name the pause was written under.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};

use crate::hook_evidence_store_gate::{hold_storage_gate, StorageGateHold};
use crate::local_store_read::STORE_FILE_NAME;

pub(crate) mod call;
pub(crate) mod control;
pub(crate) mod ended;
pub(crate) mod grant_uses;
pub(crate) mod history;
pub(crate) mod hook;
pub(crate) mod ledger;
pub(crate) mod offer;
pub(crate) mod queue;
pub(crate) mod relay;
pub(crate) mod routes;
pub(crate) mod strip;
pub(crate) mod turn;
pub(crate) mod words;

/// How long a session nobody used stays listed, so `stop --all` still reaches an idle relay.
pub(crate) const SESSION_SECONDS: i64 = 7 * 24 * 60 * 60;
const BUSY_TIMEOUT: Duration = Duration::from_millis(500);
/// How long a write waits for the store's gate before it gives up.
const GATE_WAIT: Duration = Duration::from_millis(500);

pub(crate) const CREATE: &str = "create table if not exists browser_ask_ledger (
    id integer primary key autoincrement,
    session_key text not null,
    harness text not null,
    route text not null,
    site text,
    verb text not null,
    call_digest text not null,
    asked_unix integer not null
);
create index if not exists idx_browser_ask_ledger_session
    on browser_ask_ledger (session_key, asked_unix);
create index if not exists idx_browser_ask_ledger_call
    on browser_ask_ledger (call_digest, asked_unix);
create table if not exists browser_session_control (
    session_key text primary key,
    harness text not null,
    state text not null,
    reason text not null,
    site text,
    changed_unix integer not null,
    resumed_ask integer not null default 0,
    stops integer not null default 0,
    joined text not null
);
create table if not exists browser_live_sessions (
    session_key text primary key,
    harness text not null,
    route text not null,
    browser text not null,
    first_unix integer not null,
    last_unix integer not null
);
create table if not exists browser_live_actions (
    id integer primary key autoincrement,
    session_key text not null,
    verb text not null,
    site text,
    at_unix integer not null
);
create index if not exists idx_browser_live_actions_session
    on browser_live_actions (session_key, id);
create table if not exists browser_live_sites (
    session_key text not null,
    site text not null,
    opened_unix integer not null,
    primary key (session_key, site)
)";

/// Guard's store, open with its gate held.
pub(crate) struct Store {
    pub(crate) connection: Connection,
    _gate: StorageGateHold,
}

/// Opens the store of `guard_home` for a write, with every table in place. `None` when the store
/// is missing, busy with a repair, or cannot be opened.
pub(crate) fn open(guard_home: &Path) -> Option<Store> {
    let gate = hold_storage_gate(guard_home, GATE_WAIT).ok()?;
    let connection = Connection::open_with_flags(
        guard_home.join(STORE_FILE_NAME),
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    connection.busy_timeout(BUSY_TIMEOUT).ok()?;
    prepare(&connection).ok()?;
    Some(Store {
        connection,
        _gate: gate,
    })
}

/// Puts this module's tables in place.
pub(crate) fn prepare(connection: &Connection) -> rusqlite::Result<()> {
    if !has_table(connection, "browser_live_sites")? {
        connection.execute_batch(CREATE)?;
    }
    if !has_table(connection, "browser_memory_reset")? {
        connection.execute_batch(history::CREATE)?;
    }
    if !has_table(connection, "browser_grant_uses")? {
        connection.execute_batch(grant_uses::CREATE)?;
    }
    if !has_table(connection, "browser_route_answers")? {
        connection.execute_batch(routes::CREATE)?;
    }
    if !has_table(connection, "browser_person_turns")? {
        connection.execute_batch(turn::CREATE)?;
    }
    if !has_table(connection, turn::OFFERS)? {
        connection.execute_batch(turn::CREATE_OFFERS)?;
    }
    if !has_table(connection, offer::TABLE)? {
        connection.execute_batch(offer::CREATE)?;
    }
    // On its own, so a start that failed once is noted by the next caller.
    if !grant_uses::started(connection)? {
        grant_uses::start(connection, now_unix())?;
    }
    Ok(())
}

pub(crate) fn has_table(connection: &Connection, name: &str) -> rusqlite::Result<bool> {
    connection
        .prepare_cached("select 1 from sqlite_master where type = 'table' and name = ?1")?
        .query_row(params![name], |_| Ok(()))
        .optional()
        .map(|found| found.is_some())
}

/// Every name the session `key` is known by, itself included.
pub(crate) fn aliases(
    connection: &Connection,
    key: &str,
    now_unix: i64,
) -> rusqlite::Result<BTreeSet<String>> {
    let mut names = BTreeSet::from([key.to_owned()]);
    let pairs = pairs(connection, now_unix)?;
    loop {
        let before = names.len();
        for (relay, hook) in &pairs {
            if names.contains(relay) || names.contains(hook) {
                names.insert(relay.clone());
                names.insert(hook.clone());
            }
        }
        if names.len() == before {
            return Ok(names);
        }
    }
}

/// The live pairs of a relay's session and the harness session it serves, and the names a change
/// of state was written under together.
fn pairs(connection: &Connection, now_unix: i64) -> rusqlite::Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    if has_table(connection, "browser_session_control")? {
        let mut statement = connection.prepare_cached(
            "select session_key, joined from browser_session_control where session_key <> joined",
        )?;
        for row in statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))? {
            pairs.push(row?);
        }
    }
    if !has_table(connection, "guard_relay_session_pairs")? {
        return Ok(pairs);
    }
    let mut statement = connection.prepare_cached(
        "select distinct relay_session, session_ref_digest from guard_relay_session_pairs \
         where expires_unix > ?1",
    )?;
    let rows = statement.query_map(params![now_unix], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (relay, hook) = row?;
        if let Some(relay) = crate::browser_grant_scope::session_ref_digest(Some(&relay)) {
            pairs.push((relay, hook));
        }
    }
    Ok(pairs)
}

/// The wall clock in milliseconds.
pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Drops the history that has expired from the store of `guard_home`, for the daemon's sweep.
pub(crate) fn drop_expired_history(guard_home: &Path) {
    if let Some(store) = open(guard_home) {
        let _ = history::drop_expired(&store.connection, now_unix());
        let _ = routes::drop_expired(&store.connection, now_unix());
    }
}

pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "../browser_live_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../browser_live_ask_place_tests.rs"]
mod ask_place_tests;
