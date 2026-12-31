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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use guard_command::browser_hook_route::hook_browser_route;
use guard_contracts::GuardHookEnvelopeV2;
use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use serde_json::{json, Value};

use super::call::{since, Call, HOOK_ROUTE};
use super::history::{self, KEPT_SECONDS};
use super::words::OTHER_DRIVER;
use crate::browser_driver_connect::{plan, Environment, DRIVERS, SETTINGS_VARIABLES};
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
    /// Where to look up a server the user named themselves. Used once and never written down.
    pub(super) renamed: Option<Renamed>,
    pub(super) lane: &'static str,
    pub(super) session: Option<String>,
    /// Whether Guard stopped the call without asking anyone.
    pub(super) held: bool,
}

/// A server no driver profile names, and the settings that say what it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Renamed {
    pub(super) server: String,
    pub(super) home: PathBuf,
    /// The settings variables of the process that relayed the call. `None` when nothing said them.
    pub(super) variables: Option<HashMap<String, String>>,
    /// The driver the first look found. Every record of one call names the same one, also when the
    /// settings change between two of them.
    pub(super) found: Arc<OnceLock<Option<&'static str>>>,
}

impl Renamed {
    /// The server behind a relayed call to a driver no profile names, looked up in this process's
    /// own settings until [`Call::launched_from`] says which the relay was started with.
    pub(super) fn relayed(server: Option<&str>, driver: &str) -> Option<Self> {
        let server = server.filter(|_| driver == OTHER_DRIVER)?.to_owned();
        let home = Environment::current()?.home;
        Some(Self {
            server,
            home,
            variables: None,
            found: Arc::default(),
        })
    }

    /// The first-party driver the settings of `harness` start under this name.
    fn driver(&self, harness: &str) -> Option<&'static str> {
        *self.found.get_or_init(|| self.look_up(harness))
    }

    fn look_up(&self, harness: &str) -> Option<&'static str> {
        let environment = Environment {
            home: self.home.clone(),
            variables: self.variables.clone().unwrap_or_else(|| {
                Environment::current().map_or_else(Default::default, |own| own.variables)
            }),
            claude_commands: false,
        };
        DRIVERS.iter().find_map(|driver| {
            let plan = plan(driver.id, harness, &environment).ok()?;
            let named = plan.server.connected_as.contains(&self.server);
            (plan.server.action == "already_connected" && named).then_some(driver.id)
        })
    }
}

impl Call {
    /// The same call, relayed by a process with this home folder and environment. The resident can
    /// serve AI tools started with other settings than its own, and theirs say what a server is.
    pub(crate) fn launched_from(
        mut self,
        home: &str,
        folder: Option<&str>,
        environment: &BTreeMap<String, String>,
    ) -> Self {
        if let Some(renamed) = self.renamed.as_mut().filter(|_| !home.is_empty()) {
            renamed.home = PathBuf::from(home);
            let set = SETTINGS_VARIABLES.iter().filter_map(|name| {
                let value = environment.get(*name).filter(|value| !value.is_empty())?;
                // A relative settings folder is read from where the AI tool runs.
                let value = folder.map_or_else(|| value.into(), |at| Path::new(at).join(value));
                Some(((*name).to_owned(), value.to_string_lossy().into_owned()))
            });
            renamed.variables = Some(set.collect());
        }
        self
    }
}

/// Records, on the recorder's thread, the browser call the agent's hook reported and `result`
/// answered. The caller passes the answer the agent gets, after every check of it. A call that
/// names no session counts for its route too: it was answered. A call Guard only watched does not:
/// nothing stood between it and the browser.
pub(crate) fn note_hook_answer(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    result: &Value,
) {
    let source = &envelope.source;
    if event_name != "PreToolUse" || envelope.recording_only || source.guard_home.is_empty() {
        return;
    }
    let Some((server, tool)) = hook_browser_route(harness, &envelope.raw_payload) else {
        return;
    };
    let driver = super::words::driver_id(Some(&server), &tool);
    super::call::answered_soon(Answer {
        guard_home: PathBuf::from(&source.guard_home),
        harness: harness.to_owned(),
        driver,
        renamed: (driver == OTHER_DRIVER && !source.home_dir.is_empty()).then(|| Renamed {
            server,
            home: PathBuf::from(&source.home_dir),
            variables: None,
            found: Arc::default(),
        }),
        lane: HOOK_ROUTE,
        session: envelope
            .raw_payload
            .as_object()
            .and_then(|payload| session_ref_digest(harness, payload)),
        held: result.get("minimum_action").and_then(Value::as_str) == Some("block"),
    });
}

impl Answer {
    /// The same call, with the driver of a server the user named themselves looked up.
    pub(super) fn named(mut self) -> Self {
        let renamed = self.renamed.take();
        self.driver = renamed
            .and_then(|renamed| renamed.driver(&self.harness))
            .unwrap_or(self.driver);
        self
    }

    /// Counts a call that happened at `at_ms`, unless the user cleared this device's browser
    /// memory since.
    pub(super) fn write_unless_forgotten(
        &self,
        connection: &Connection,
        at_ms: i64,
    ) -> rusqlite::Result<()> {
        if since(history::device_forgotten_ms(connection), at_ms) {
            return Ok(());
        }
        let listed = !since(history::forgotten_ms(connection), at_ms);
        self.write(connection, listed, at_ms / 1_000)
    }

    #[cfg(test)]
    pub(super) fn of_hook_for_test(guard_home: &Path, lane: &'static str, session: &str) -> Self {
        Self {
            guard_home: guard_home.to_owned(),
            harness: "claude-code".to_owned(),
            driver: OTHER_DRIVER,
            renamed: None,
            lane,
            session: Some(session.to_owned()),
            held: false,
        }
    }

    /// Counts the call, which its route already lists, as made safe. When the history was cleared
    /// since, the call is in the row without a session.
    pub(super) fn made_safe_in(&self, connection: &Connection) -> rusqlite::Result<()> {
        connection
            .execute(
                "update browser_route_answers set made_safe = made_safe + 1 \
                 where harness = ?1 and driver = ?2 and lane = ?3 and session_key = \
                 (select max(session_key) from browser_route_answers where harness = ?1 \
                 and driver = ?2 and lane = ?3 and session_key in (?4, ''))",
                params![
                    self.harness,
                    self.driver,
                    self.lane,
                    self.session.as_deref().unwrap_or(NO_SESSION),
                ],
            )
            .map(drop)
    }

    /// Adds the call to its route. `listed` is false once the user forgot the history since the
    /// call: the route still counts it, under no session.
    pub(super) fn write(
        &self,
        connection: &Connection,
        listed: bool,
        now_unix: i64,
    ) -> rusqlite::Result<()> {
        let session = self.session.as_deref().filter(|_| listed);
        let renamed = self.renamed.as_ref();
        let driver = renamed
            .and_then(|renamed| renamed.driver(&self.harness))
            .unwrap_or(self.driver);
        connection.execute(
            "insert into browser_route_answers \
             (harness, driver, lane, session_key, answered, held, made_safe, last_unix, version) \
             values (?1, ?2, ?3, ?4, 1, ?5, 0, ?6, ?7) \
             on conflict (harness, driver, lane, session_key) do update set \
             answered = answered + 1, held = held + excluded.held, \
             last_unix = max(last_unix, excluded.last_unix), version = excluded.version",
            params![
                self.harness,
                driver,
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

impl Counts {
    /// What Guard did in a session listed under several names.
    ///
    /// The hook and the relay may both have seen one call, so for each driver the lane that saw the
    /// most counts; calls of two names in one lane are different calls and add up. A card is the
    /// same card when both lanes raised it for the same step.
    pub(crate) fn of_session(
        connection: &Connection,
        names: &BTreeSet<String>,
    ) -> rusqlite::Result<Self> {
        let names = json!(names).to_string();
        let mut counts = Self::default();
        if super::has_table(connection, "browser_route_answers")? {
            (counts.answered, counts.held, counts.made_safe) = connection.query_row(
                "select coalesce(sum(answered), 0), coalesce(sum(held), 0), \
                 coalesce(sum(made_safe), 0) from (select max(answered) as answered, \
                 max(held) as held, max(made_safe) as made_safe from (select driver, \
                 sum(answered) as answered, sum(held) as held, sum(made_safe) as made_safe \
                 from browser_route_answers \
                 where session_key in (select value from json_each(?1)) \
                 group by driver, lane) group by driver)",
                params![names],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
        }
        if super::has_table(connection, "browser_ask_ledger")? {
            counts.cards = connection.query_row(
                "select coalesce(sum(cards), 0) from (select max(cards) as cards from (select \
                 call_digest, count(*) as cards from browser_ask_ledger \
                 where session_key in (select value from json_each(?1)) \
                 group by call_digest, route) group by call_digest)",
                params![names],
                |row| row.get(0),
            )?;
        }
        Ok(counts)
    }

    pub(crate) fn row(self) -> Value {
        json!({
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
/// session, and drops the session's own row. Both happen or neither does, so no call is counted
/// twice.
fn fold(connection: &Connection, before_unix: i64) -> rusqlite::Result<()> {
    if !connection.is_autocommit() {
        return fold_in(connection, before_unix);
    }
    let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    fold_in(&write, before_unix)?;
    write.commit()
}

fn fold_in(connection: &Connection, before_unix: i64) -> rusqlite::Result<()> {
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
