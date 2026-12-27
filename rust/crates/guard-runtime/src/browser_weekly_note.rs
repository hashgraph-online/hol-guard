//! What Guard did in the browser last week, in one line of three numbers.
//!
//! The note is worked out on this device from the counts Guard keeps for each connection. It holds
//! no site, no page text and nothing the agent typed. The dashboard shows it; it never becomes a
//! system notification.
//!
//! | Request | Does |
//! | --- | --- |
//! | `GET /v1/browser/weekly-note` | The note, or none, and whether the person wants one. |
//! | `POST /v1/browser/weekly-note` | `{"on": bool}` turns it on or off. `{"seen": to_unix}` closes that note, `{"seen": true}` the one there is. |

use std::collections::BTreeMap;
use std::path::Path;

use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::browser_live;
use crate::browser_notice_state as state;
use crate::browser_routes::{error, ok, read_body, RouteAnswer, INVALID_REQUEST};

pub(crate) const PATH: &str = "/v1/browser/weekly-note";
const NAME: &str = "weekly-note";
const WEEK_SECONDS: i64 = 7 * 24 * 60 * 60;
/// How long the second route may take to write down an ask the first one wrote.
const SAME_ASK_SECONDS: i64 = 600;
const UNAVAILABLE: &str = "browser_weekly_note_unavailable";

/// What Guard did in a week.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Counts {
    held: i64,
    asked: i64,
    made_safe: i64,
}

/// The steps held and made safe so far, by connection and by the lane that saw them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Totals(BTreeMap<String, BTreeMap<String, (i64, i64)>>);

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
    began: Option<(i64, Totals)>,
    /// The last ask of the week before.
    #[serde(default)]
    last_ask: i64,
    note: Option<Note>,
}

impl Week {
    /// Starts a week at `now_unix`: everything Guard has counted so far is before it.
    fn begin(&mut self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        self.began = Some((now_unix, Totals::now(connection)?));
        self.last_ask = browser_live::ledger::last_ask(connection)?;
        Ok(())
    }
}

impl Totals {
    fn now(connection: &Connection) -> rusqlite::Result<Self> {
        let mut totals = Self::default();
        if !browser_live::has_table(connection, "browser_route_answers")? {
            return Ok(totals);
        }
        let mut query = connection.prepare(
            "select harness, driver, lane, sum(held), sum(made_safe) from browser_route_answers \
             group by harness, driver, lane",
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let (harness, driver): (String, String) = (row.get(0)?, row.get(1)?);
            totals
                .0
                .entry(format!("{harness}/{driver}"))
                .or_default()
                .insert(row.get(2)?, (row.get(3)?, row.get(4)?));
        }
        Ok(totals)
    }

    /// The steps held and made safe since `before`. Two lanes can see the same step, so each
    /// connection counts in the lane that saw the most. Totals the person has cleared since then
    /// count from nothing.
    fn since(&self, before: &Self) -> (i64, i64) {
        let added = |now: i64, then: i64| if now < then { now } else { now - then };
        let mut sum = (0, 0);
        for (route, lanes) in &self.0 {
            let mut most = (0, 0);
            for (lane, (held, made_safe)) in lanes {
                let then = before.0.get(route).and_then(|lanes| lanes.get(lane));
                let then = then.copied().unwrap_or_default();
                most.0 = most.0.max(added(*held, then.0));
                most.1 = most.1.max(added(*made_safe, then.1));
            }
            sum = (sum.0 + most.0, sum.1 + most.1);
        }
        sum
    }
}

/// The asks since `since` that came after the ask `last`. The hook and the relay can both write down one ask, so a row that the
/// other route wrote just before for the same call is not another one.
fn asked(connection: &Connection, since: i64, last: i64) -> rusqlite::Result<i64> {
    if !browser_live::has_table(connection, "browser_ask_ledger")? {
        return Ok(0);
    }
    connection.query_row(
        "select count(*) from browser_ask_ledger a where a.asked_unix >= ?1 and a.id > ?3 and not exists \
         (select 1 from browser_ask_ledger b where b.call_digest = a.call_digest and \
         b.route <> a.route and b.id < a.id and \
         b.asked_unix between a.asked_unix - ?2 and a.asked_unix)",
        params![since, SAME_ASK_SECONDS, last],
        |row| row.get(0),
    )
}

/// Reads the week, changes it and writes it as one step, so two writers cannot undo each other.
fn update<T>(
    connection: &Connection,
    change: impl FnOnce(&Connection, &mut Week) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    let write = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    let before: Week = state::read(&write, NAME)?;
    let mut week = before.clone();
    let answer = change(&write, &mut week)?;
    if week != before {
        state::write(&write, NAME, &week)?;
    }
    write.commit()?;
    Ok(answer)
}

/// Closes the week when seven days have passed. An empty week leaves no note.
pub(crate) fn tick(connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
    update(connection, |connection, week| {
        match &week.began {
            // A clock set back starts the week again.
            Some((at, _)) if (*at..*at + WEEK_SECONDS).contains(&now_unix) => return Ok(()),
            Some((at, before)) if now_unix > *at => {
                let (held, made_safe) = Totals::now(connection)?.since(before);
                let counts = Counts {
                    held,
                    asked: asked(connection, *at, week.last_ask)?,
                    made_safe,
                };
                week.note = (!week.off && counts != Counts::default()).then_some(Note {
                    from_unix: *at,
                    to_unix: now_unix,
                    counts,
                });
            }
            _ => {}
        }
        week.begin(connection, now_unix)
    })
}

/// Removes the note and starts the week again, as part of the caller's write. Whether the person
/// wants a note stays.
pub(crate) fn forget(connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
    let mut week: Week = state::read(connection, NAME)?;
    if week == Week::default() {
        return Ok(());
    }
    week.note = None;
    week.begin(connection, now_unix)?;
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
        let Some(change) = change else {
            return Ok(row(&state::read(connection, NAME)?));
        };
        update(connection, |connection, week| {
            change.apply(connection, week)?;
            Ok(row(week))
        })
    };
    shown().map_or_else(|_| error(503, UNAVAILABLE), ok)
}

#[derive(Debug, Clone, Copy)]
enum Change {
    On(bool),
    /// The person has seen the note that ends at this time, or the one there is.
    Seen(Option<i64>),
}

impl Change {
    fn apply(self, connection: &Connection, week: &mut Week) -> rusqlite::Result<()> {
        match self {
            Self::On(on) => {
                if on && week.off {
                    // The time it was off is in no note.
                    week.began = Some((browser_live::now_unix(), Totals::now(connection)?));
                }
                week.off = !on;
                week.note = None;
            }
            Self::Seen(ends) => {
                week.note = week
                    .note
                    .take()
                    .filter(|note| ends.is_some_and(|ends| ends != note.to_unix));
            }
        }
        Ok(())
    }
}

fn change(body: &[u8]) -> Result<Change, RouteAnswer> {
    let fields = read_body(body)?;
    let (on, seen) = (fields.get("on"), fields.get("seen"));
    match (on.and_then(Value::as_bool), seen, fields.len()) {
        (Some(on), None, 1) => Ok(Change::On(on)),
        (None, Some(Value::Bool(true)), 1) => Ok(Change::Seen(None)),
        (None, Some(Value::Number(ends)), 1) if ends.is_i64() => Ok(Change::Seen(ends.as_i64())),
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
