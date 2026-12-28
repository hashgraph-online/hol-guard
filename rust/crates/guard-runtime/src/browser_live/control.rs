//! Pause and stop for one browser session (BPN-T069, BPN-T070).
//!
//! | State   | Set by                                  | Ends                                   |
//! | ------- | --------------------------------------- | -------------------------------------- |
//! | paused  | the ask cap, or the user                | when the user continues or stops it    |
//! | stopped | the user                                | never; a new agent session starts anew |
//!
//! While either stands, every browser call of the session is refused with one plain line, on the
//! hook route and on the relay route, and a stop also drops the relay's browser connection. A
//! state is written under every name the session has, so it still holds once a pair expires, and
//! the rows stay joined, so a continue releases all of them.
//! Nothing here can allow a call: continuing only lifts the refusal, and the call is then decided
//! as any other.

use std::collections::BTreeSet;

use rusqlite::{params, Connection, OptionalExtension};

use super::ledger::{self, Window};

pub(crate) const STOPPED_REASON: &str = "browser_session_stopped";
pub(crate) const PAUSED_REASON: &str = "browser_session_paused";
pub(crate) const UNREADABLE_REASON: &str = "browser_session_state_unreadable";
pub(crate) const UNREADABLE_LINE: &str =
    "Guard could not read whether the user stopped this browser session. Try again.";
pub(crate) const STOPPED_LINE: &str =
    "The user stopped this browser session. Do not use the browser again in this session.";
pub(crate) const PAUSED_LINE: &str =
    "The user paused this browser session. Wait for the user to continue it.";
pub(crate) const CAP_LINE: &str =
    "Guard paused this browser session because it asked for too many \
     approvals in ten minutes. The user can continue, stop it or block the site in Guard.";
/// The row `stop --all` leaves for relays that no call has named yet.
pub(crate) const EVERY_SESSION: &str = "*";
/// How long the moment of a continue is kept. A pause and a stop stay until the user changes them.
const KEEP_SECONDS: i64 = 30 * 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum State {
    Running,
    Paused,
    Stopped,
}

impl State {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
        }
    }

    /// A word this build does not know is read as a stop, never as running.
    fn parse(name: &str) -> Self {
        match name {
            "running" => Self::Running,
            "paused" => Self::Paused,
            _ => Self::Stopped,
        }
    }
}

/// Who set a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    User,
    AskCap,
}

impl Cause {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::AskCap => "ask-cap",
        }
    }
}

/// The state of one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Control {
    pub(crate) state: State,
    pub(crate) cause: Cause,
    /// The site that raised the most asks, when the cap paused the session.
    pub(crate) site: Option<String>,
    pub(crate) changed_unix: i64,
    /// The last ledger row before the user continued. Asks up to it no longer count.
    pub(crate) resumed_ask: i64,
    /// How many stops were given. A relay compares it with the count it started at.
    stops: i64,
}

impl Control {
    /// The reason code and plain line that refuse a call, or `None` while the session runs.
    pub(crate) fn refusal(&self) -> Option<(&'static str, &'static str)> {
        match (self.state, self.cause) {
            (State::Running, _) => None,
            (State::Stopped, _) => Some((STOPPED_REASON, STOPPED_LINE)),
            (State::Paused, Cause::User) => Some((PAUSED_REASON, PAUSED_LINE)),
            (State::Paused, Cause::AskCap) => Some((PAUSED_REASON, CAP_LINE)),
        }
    }
}

/// The state the names in `names` hold together: the strictest one, and the latest continue.
pub(crate) fn read(
    connection: &Connection,
    names: &BTreeSet<String>,
) -> rusqlite::Result<Option<Control>> {
    if !super::has_table(connection, "browser_session_control")? {
        return Ok(None);
    }
    let mut statement = connection.prepare_cached(
        "select state, reason, site, changed_unix, resumed_ask, stops \
         from browser_session_control where session_key = ?1",
    )?;
    let mut held: Option<Control> = None;
    for name in names {
        let row = statement
            .query_row(params![name], |row| {
                Ok(Control {
                    state: State::parse(&row.get::<_, String>(0)?),
                    cause: match row.get::<_, String>(1)?.as_str() {
                        "ask-cap" => Cause::AskCap,
                        _ => Cause::User,
                    },
                    site: row.get(2)?,
                    changed_unix: row.get(3)?,
                    resumed_ask: row.get(4)?,
                    stops: row.get(5)?,
                })
            })
            .optional()?;
        held = match (held, row) {
            (Some(held), Some(row)) => {
                let resumed_ask = held.resumed_ask.max(row.resumed_ask);
                let stops = held.stops.max(row.stops);
                let strictest = if row.state > held.state { row } else { held };
                Some(Control {
                    resumed_ask,
                    stops,
                    ..strictest
                })
            }
            (held, row) => held.or(row),
        };
    }
    Ok(held)
}

/// The refusal that stands for the session `key`, or `None` while it runs.
pub(crate) fn refusal(
    connection: &Connection,
    key: &str,
    now_unix: i64,
) -> rusqlite::Result<Option<(&'static str, &'static str)>> {
    if !super::has_table(connection, "browser_session_control")? {
        return Ok(None);
    }
    let names = super::aliases(connection, key, now_unix)?;
    Ok(read(connection, &names)?.and_then(|held| held.refusal()))
}

/// A change to a session's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change<'a> {
    Pause { cause: Cause, site: Option<&'a str> },
    Continue,
    Stop,
}

/// Whether a session that Guard paused itself still waits for the person.
pub(crate) fn guard_paused(connection: &Connection) -> rusqlite::Result<bool> {
    connection.query_row(
        "select exists (select 1 from browser_session_control where state = ?1 and reason = ?2)",
        params![State::Paused.name(), Cause::AskCap.name()],
        |row| row.get(0),
    )
}

/// Applies `change` to every name of the session `key`, and returns those names. A stopped
/// session stays stopped, so a pause or a continue on one changes nothing.
pub(crate) fn apply(
    connection: &Connection,
    key: &str,
    harness: &str,
    change: Change<'_>,
    now_unix: i64,
) -> rusqlite::Result<BTreeSet<String>> {
    let names = super::aliases(connection, key, now_unix)?;
    connection.execute(
        "delete from browser_session_control where state = 'running' and changed_unix <= ?1",
        params![now_unix - KEEP_SECONDS],
    )?;
    let held = read(connection, &names)?;
    let resumed = held.as_ref().map_or(0, |held| held.resumed_ask);
    let stops = held.as_ref().map_or(0, |held| held.stops) + i64::from(change == Change::Stop);
    let stopped = held.is_some_and(|held| held.state == State::Stopped);
    let (state, cause, site, resumed) = match change {
        Change::Stop => (State::Stopped, Cause::User, None, resumed),
        _ if stopped => return Ok(names),
        Change::Pause { cause, site } => (State::Paused, cause, site, resumed),
        Change::Continue => (
            State::Running,
            Cause::User,
            None,
            ledger::last_ask(connection)?,
        ),
    };
    for name in &names {
        connection.execute(
            "insert or replace into browser_session_control \
             (session_key, harness, state, reason, site, changed_unix, resumed_ask, stops, joined) \
             values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                name,
                harness,
                state.name(),
                cause.name(),
                site,
                now_unix,
                resumed,
                stops,
                key
            ],
        )?;
    }
    Ok(names)
}

/// How many times `stop --all` was given. A relay keeps the count it started at, so a stop given
/// in the second it started is told apart from one given just before.
pub(crate) fn stops_of_all(connection: &Connection) -> rusqlite::Result<i64> {
    stops_of_all_since(connection).map(|(stops, _)| stops)
}

/// The count of [`stops_of_all`], and when the last one was given.
pub(super) fn stops_of_all_since(connection: &Connection) -> rusqlite::Result<(i64, i64)> {
    let names = BTreeSet::from([EVERY_SESSION.to_owned()]);
    Ok(read(connection, &names)?.map_or((0, 0), |held| (held.stops, held.changed_unix)))
}

/// Whether `call_digest` would be one more different ask than `cap` allows, and then the site that
/// raised the most. `None` for a call already in the window or one within the cap, which asks as
/// before.
pub(crate) fn over_cap(
    connection: &Connection,
    key: &str,
    call_digest: &str,
    cap: usize,
    now_unix: i64,
) -> rusqlite::Result<Option<Option<String>>> {
    let names = super::aliases(connection, key, now_unix)?;
    let window = Window::of(connection, &names, now_unix)?;
    if window.len() < cap || window.holds(call_digest) {
        return Ok(None);
    }
    Ok(Some(window.worst_site()))
}
