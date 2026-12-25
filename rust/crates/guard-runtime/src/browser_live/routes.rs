//! Which browser routes Guard has answered a call from, and how often (SBP-T002, SBP-T013).
//!
//! | Table                   | Holds                                                          |
//! | ----------------------- | -------------------------------------------------------------- |
//! | `browser_route_answers` | per agent, driver profile, lane and session: counts, last time |
//!
//! A route is *Protected* only when Guard has answered a call from it, so the row is written from
//! the answer itself and never from a settings file. The row names a shipped driver profile or
//! [`OTHER_DRIVER`](super::words::OTHER_DRIVER). It holds counts and a time: no site, no tool, no
//! argument, no page text, and no name the user gave a server.
//!
//! One call can be answered twice, by the agent's hook and by Guard's own relay. The `lane` keeps
//! the two apart, so a reader never adds one call up twice. The cards of a session are not counted
//! here: `browser_ask_ledger` already holds one row for each.

use std::collections::BTreeSet;
use std::path::PathBuf;

use guard_command::browser_hook_mcp::hook_browser_mcp_call;
use guard_contracts::{GuardHookEnvelopeV2, PreToolResultV1};
use rusqlite::{params, Connection};
use serde_json::Value;

use super::call::HOOK_ROUTE;
use super::history::KEPT_SECONDS;
use crate::hook_direct::saved_decision::review_request::browser::session_ref_digest;

pub(super) const CREATE: &str = "create table if not exists browser_route_answers (
    harness text not null,
    driver text not null,
    lane text not null,
    session_key text not null,
    answered integer not null,
    held integer not null,
    made_safe integer not null,
    last_unix integer not null,
    version text not null,
    primary key (harness, driver, lane, session_key)
)";

/// The key of the row that keeps the counts of sessions no longer listed one by one, and of calls
/// that named no session.
const NO_SESSION: &str = "";

/// One browser call Guard answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(super) guard_home: PathBuf,
    pub(super) harness: String,
    pub(super) driver: &'static str,
    pub(super) lane: &'static str,
    pub(super) session: Option<String>,
    /// Whether Guard stopped the call without asking anyone.
    pub(super) held: bool,
}

/// Records, on the recorder's thread, the browser call the agent's hook reported and `verdict`
/// answered. A call that names no session counts for its route too: it was answered.
pub(crate) fn note_hook_answer(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    verdict: &PreToolResultV1,
) {
    if verdict.action.event != "PreToolUse" || envelope.source.guard_home.is_empty() {
        return;
    }
    let Some(called) = hook_browser_mcp_call(harness, &envelope.raw_payload) else {
        return;
    };
    let server = called.artifact.metadata.get("server_name");
    super::call::answered_soon(Answer {
        guard_home: PathBuf::from(&envelope.source.guard_home),
        harness: harness.to_owned(),
        driver: super::words::driver_id(
            server.and_then(Value::as_str),
            called.artifact.command.as_deref().unwrap_or_default(),
        ),
        lane: HOOK_ROUTE,
        session: envelope
            .raw_payload
            .as_object()
            .and_then(|payload| session_ref_digest(harness, payload)),
        held: verdict.minimum_action == "block" && !envelope.recording_only,
    });
}

impl Answer {
    /// Adds the call to its route. `listed` is false once the user forgot the history since the
    /// call: the route still counts it, under no session.
    pub(super) fn write(
        &self,
        connection: &Connection,
        listed: bool,
        now_unix: i64,
    ) -> rusqlite::Result<()> {
        let session = self.session.as_deref().filter(|_| listed);
        connection.execute(
            "insert into browser_route_answers \
             (harness, driver, lane, session_key, answered, held, made_safe, last_unix, version) \
             values (?1, ?2, ?3, ?4, 1, ?5, 0, ?6, ?7) \
             on conflict (harness, driver, lane, session_key) do update set \
             answered = answered + 1, held = held + excluded.held, \
             last_unix = max(last_unix, excluded.last_unix), version = excluded.version",
            params![
                self.harness,
                self.driver,
                self.lane,
                session.unwrap_or(NO_SESSION),
                i64::from(self.held),
                now_unix,
                crate::daemon_edge::package_version(),
            ],
        )?;
        Ok(())
    }
}

/// What Guard has answered on one route of one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answered {
    pub(crate) harness: String,
    pub(crate) driver: String,
    pub(crate) lane: String,
    pub(crate) answered: i64,
    pub(crate) held: i64,
    pub(crate) made_safe: i64,
    pub(crate) last_unix: i64,
    /// The Guard version that answered last.
    pub(crate) version: String,
}

/// Every route Guard has answered, all sessions together, the latest first.
pub(crate) fn answered(connection: &Connection) -> rusqlite::Result<Vec<Answered>> {
    if !super::has_table(connection, "browser_route_answers")? {
        return Ok(Vec::new());
    }
    // `version` comes from the row that holds `max(last_unix)`.
    let mut statement = connection.prepare(
        "select harness, driver, lane, sum(answered), sum(held), sum(made_safe), max(last_unix), \
         version from browser_route_answers group by harness, driver, lane \
         order by max(last_unix) desc, harness, driver, lane",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(Answered {
            harness: row.get(0)?,
            driver: row.get(1)?,
            lane: row.get(2)?,
            answered: row.get(3)?,
            held: row.get(4)?,
            made_safe: row.get(5)?,
            last_unix: row.get(6)?,
            version: row.get(7)?,
        })
    })?;
    rows.collect()
}

/// The counts of one browser session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub(crate) answered: i64,
    pub(crate) cards: i64,
    pub(crate) held: i64,
    pub(crate) made_safe: i64,
}

/// What Guard did in the session `key`.
fn counts(connection: &Connection, key: &str) -> rusqlite::Result<Counts> {
    let mut counts = Counts::default();
    if super::has_table(connection, "browser_route_answers")? {
        (counts.answered, counts.held, counts.made_safe) = connection.query_row(
            "select coalesce(sum(answered), 0), coalesce(sum(held), 0), \
             coalesce(sum(made_safe), 0) from browser_route_answers where session_key = ?1",
            params![key],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    }
    if super::has_table(connection, "browser_ask_ledger")? {
        counts.cards = connection.query_row(
            "select count(*) from browser_ask_ledger where session_key = ?1",
            params![key],
            |row| row.get(0),
        )?;
    }
    Ok(counts)
}

impl Counts {
    /// What Guard did in a session listed under several names. The hook and the relay may both have
    /// seen one call, so each count is that of the name that saw the most.
    pub(crate) fn of_session(
        connection: &Connection,
        names: &BTreeSet<String>,
    ) -> rusqlite::Result<Self> {
        names.iter().try_fold(Self::default(), |most, name| {
            let seen = counts(connection, name)?;
            Ok(Self {
                answered: most.answered.max(seen.answered),
                cards: most.cards.max(seen.cards),
                held: most.held.max(seen.held),
                made_safe: most.made_safe.max(seen.made_safe),
            })
        })
    }

    pub(crate) fn row(self) -> serde_json::Value {
        serde_json::json!({
            "answered": self.answered,
            "cards": self.cards,
            "held": self.held,
            "made_safe": self.made_safe,
        })
    }
}

/// Forgets which session made the calls, and keeps each route's totals. With `device`, forgets the
/// routes as well.
pub(crate) fn forget(connection: &Connection, device: bool) -> rusqlite::Result<()> {
    if device {
        connection.execute("delete from browser_route_answers", [])?;
        return Ok(());
    }
    fold(connection, i64::MAX)
}

/// Keeps no session longer than the history does.
pub(super) fn drop_expired(connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
    fold(connection, now_unix - KEPT_SECONDS)
}

/// Adds the counts of every session last seen before `before_unix` to its route's row without a
/// session, and drops the session's own row.
fn fold(connection: &Connection, before_unix: i64) -> rusqlite::Result<()> {
    connection.execute(
        "insert into browser_route_answers \
         (harness, driver, lane, session_key, answered, held, made_safe, last_unix, version) \
         select harness, driver, lane, '', sum(answered), sum(held), sum(made_safe), \
         max(last_unix), version from browser_route_answers \
         where session_key <> '' and last_unix < ?1 group by harness, driver, lane \
         on conflict (harness, driver, lane, session_key) do update set \
         answered = answered + excluded.answered, held = held + excluded.held, \
         made_safe = made_safe + excluded.made_safe, \
         version = case when excluded.last_unix > last_unix then excluded.version else version end, \
         last_unix = max(last_unix, excluded.last_unix)",
        params![before_unix],
    )?;
    connection.execute(
        "delete from browser_route_answers where session_key <> '' and last_unix < ?1",
        params![before_unix],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "../browser_live_route_answers_tests.rs"]
mod tests;
