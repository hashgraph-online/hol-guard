//! What Guard did in the browser last week, in one line of three numbers.
//!
//! The note is worked out on this device from the counts Guard keeps for each connection. It holds
//! no site, no page text and nothing the agent typed. The dashboard shows it; it never becomes a
//! system notification.
//!
//! | Request | Does |
//! | --- | --- |
//! | `GET /v1/browser/weekly-note` | The note, or none, and whether the person wants one. |
//! | `POST /v1/browser/weekly-note` | `{"on": bool}` turns it on or off, `{"seen": true}` closes this one. |

use std::path::Path;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::browser_live;
use crate::browser_notice_state as state;
use crate::browser_routes::{error, ok, read_body, RouteAnswer, INVALID_REQUEST};

pub(crate) const PATH: &str = "/v1/browser/weekly-note";
const NAME: &str = "weekly-note";
const WEEK_SECONDS: i64 = 7 * 24 * 60 * 60;
const UNAVAILABLE: &str = "browser_weekly_note_unavailable";

/// Running totals, or what was added to them in a week.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Counts {
    held: i64,
    asked: i64,
    made_safe: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Note {
    from_unix: i64,
    to_unix: i64,
    counts: Counts,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Week {
    off: bool,
    /// When the week that runs now began, and the totals at that moment.
    began: Option<(i64, Counts)>,
    note: Option<Note>,
}

impl Counts {
    /// The totals so far. A hold or a step made safe is counted once for each connection, in the
    /// lane that saw the most, as the activity page counts them.
    fn total(connection: &Connection, asked_since: i64) -> rusqlite::Result<Self> {
        let mut counts = Self::default();
        if browser_live::has_table(connection, "browser_route_answers")? {
            (counts.held, counts.made_safe) = connection.query_row(
                "select coalesce(sum(held), 0), coalesce(sum(made_safe), 0) from (select \
                 max(held) as held, max(made_safe) as made_safe from (select harness, driver, \
                 sum(held) as held, sum(made_safe) as made_safe from browser_route_answers \
                 group by harness, driver, lane) group by harness, driver)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
        }
        if browser_live::has_table(connection, "browser_ask_ledger")? {
            counts.asked = connection.query_row(
                "select count(distinct call_digest) from browser_ask_ledger where asked_unix >= ?1",
                params![asked_since],
                |row| row.get(0),
            )?;
        }
        Ok(counts)
    }

    /// What a week added. Totals the person has cleared since then count from nothing.
    fn since(self, before: Self) -> Self {
        let added = |now: i64, then: i64| if now < then { now } else { now - then };
        Self {
            held: added(self.held, before.held),
            asked: self.asked,
            made_safe: added(self.made_safe, before.made_safe),
        }
    }

    fn is_empty(self) -> bool {
        self == Self::default()
    }
}

/// Closes the week when seven days have passed. An empty week leaves no note.
pub(crate) fn tick(connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
    let mut week: Week = state::read(connection, NAME)?;
    let started = week.began.map_or(now_unix, |(at, _)| at);
    let total = Counts::total(connection, started)?;
    match week.began {
        // A clock set back starts the week again.
        Some((at, _)) if (at..at + WEEK_SECONDS).contains(&now_unix) => return Ok(()),
        Some((at, before)) if now_unix > at => {
            let counts = total.since(before);
            week.note = (!week.off && !counts.is_empty()).then_some(Note {
                from_unix: at,
                to_unix: now_unix,
                counts,
            });
        }
        _ => {}
    }
    week.began = Some((now_unix, total));
    state::write(connection, NAME, &week)
}

pub(crate) fn owns(method: &str, path: &str) -> bool {
    path == PATH && matches!(method, "GET" | "POST")
}

pub(crate) fn answer(guard_home: &Path, method: &str, body: &[u8]) -> RouteAnswer {
    let answered = match method {
        "GET" => Ok(None),
        _ => change(body).map(Some),
    };
    let change = match answered {
        Ok(change) => change,
        Err(refused) => return refused,
    };
    let Some(store) = browser_live::open(guard_home) else {
        return error(503, UNAVAILABLE);
    };
    let connection = &store.connection;
    let shown = || -> rusqlite::Result<Value> {
        let mut week: Week = state::read(connection, NAME)?;
        if let Some(change) = change {
            if let Change::On(on) = change {
                week.off = !on;
            }
            week.note = None;
            state::write(connection, NAME, &week)?;
        }
        Ok(row(&week))
    };
    shown().map_or_else(|_| error(503, UNAVAILABLE), ok)
}

#[derive(Debug, Clone, Copy)]
enum Change {
    On(bool),
    Seen,
}

fn change(body: &[u8]) -> Result<Change, RouteAnswer> {
    let fields = read_body(body)?;
    let (on, seen) = (fields.get("on"), fields.get("seen"));
    match (on.and_then(Value::as_bool), seen, fields.len()) {
        (Some(on), None, 1) => Ok(Change::On(on)),
        (None, Some(Value::Bool(true)), 1) => Ok(Change::Seen),
        _ => Err(error(400, INVALID_REQUEST)),
    }
}

fn row(week: &Week) -> Value {
    let note = week.note.as_ref().filter(|_| !week.off).map(|note| {
        json!({
            "from_unix": note.from_unix,
            "to_unix": note.to_unix,
            "held": note.counts.held,
            "asked": note.counts.asked,
            "made_safe": note.counts.made_safe,
        })
    });
    json!({"on": !week.off, "note": note})
}

#[cfg(test)]
#[path = "browser_weekly_note_tests.rs"]
mod tests;
