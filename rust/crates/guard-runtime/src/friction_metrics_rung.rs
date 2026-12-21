//! The sandbox split of the `hol-guard metrics` rates: tool calls and asks
//! counted by the rung their harness stood on at the time.
//!
//! Receipts and asks carry no rung. The rung of a harness at a moment is read
//! from the rung timeline (`rung_timeline`), and each harness's window is cut
//! at its timeline lines so every count falls in exactly one rung. A harness
//! with no line counts at rung 0. Aggregate counts only: a harness name and a
//! rung number are the only labels.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rusqlite::{params, Connection, OpenFlags};
use serde_json::{json, Value};

use super::{number, per_thousand, Window};
use crate::rung_timeline::{self, Entry};

/// `(tool calls, asks)` per `(harness, rung)`.
pub(super) type Split = BTreeMap<(String, u8), (u64, u64)>;

/// The pieces of a window one rung covers, for `harness`: `(from, to, rung)`.
fn segments(
    entries: &[Entry],
    harness: &str,
    since: &str,
    until: &str,
) -> Vec<(String, String, u8)> {
    let mut rung = 0;
    let mut start = since.to_owned();
    let mut out = Vec::new();
    for entry in entries.iter().filter(|entry| entry.harness == harness) {
        if entry.at.as_str() <= since {
            rung = entry.rung;
            continue;
        }
        if entry.at.as_str() >= until {
            break;
        }
        out.push((start, entry.at.clone(), rung));
        start = entry.at.clone();
        rung = entry.rung;
    }
    out.push((start, until.to_owned(), rung));
    out
}

fn counted(
    connection: &Connection,
    sql: &str,
    harness: &str,
    from: &str,
    to: &str,
) -> rusqlite::Result<u64> {
    connection
        .query_row(sql, params![harness, from, to], |row| row.get::<_, i64>(0))
        .map(|value| u64::try_from(value).unwrap_or(0))
}

/// Tool calls and asks in `[since, until)` split by harness and rung.
pub(super) fn split(
    connection: &Connection,
    entries: &[Entry],
    since: &str,
    until: &str,
) -> rusqlite::Result<Split> {
    let mut harnesses = BTreeSet::new();
    let mut statement = connection.prepare(
        "select harness from native_hook_decision_receipts
         where recorded_at >= ?1 and recorded_at < ?2 and event_name = 'PreToolUse'
         union
         select harness from approval_requests
         where created_at >= ?1 and created_at < ?2 and watch_only_observation = 0",
    )?;
    for row in statement.query_map(params![since, until], |row| row.get::<_, String>(0))? {
        harnesses.insert(row?);
    }
    let mut split = Split::new();
    for harness in harnesses {
        for (from, to, rung) in segments(entries, &harness, since, until) {
            let calls = counted(
                connection,
                "select count(*) from native_hook_decision_receipts
                 where harness = ?1 and recorded_at >= ?2 and recorded_at < ?3
                   and event_name = 'PreToolUse'",
                &harness,
                &from,
                &to,
            )?;
            let asks = counted(
                connection,
                "select count(*) from approval_requests
                 where harness = ?1 and created_at >= ?2 and created_at < ?3
                   and watch_only_observation = 0",
                &harness,
                &from,
                &to,
            )?;
            let slot = split.entry((harness.clone(), rung)).or_default();
            slot.0 += calls;
            slot.1 += asks;
        }
    }
    Ok(split)
}

fn side((calls, asks): (u64, u64)) -> Value {
    json!({
        "toolCalls": calls,
        "asks": asks,
        "asksPerThousandToolCalls": per_thousand(asks, calls),
    })
}

/// The split as the report holds it: the two numbers the sandbox switch is
/// judged by (rung 0 against any higher rung) and the rate at every rung.
pub(super) fn to_json(split: &Split, exclude: &[String]) -> Value {
    let mut rungs: BTreeMap<u8, (u64, u64)> = BTreeMap::new();
    for ((harness, rung), (calls, asks)) in split {
        if exclude.iter().any(|name| name == harness) {
            continue;
        }
        let slot = rungs.entry(*rung).or_default();
        slot.0 += calls;
        slot.1 += asks;
    }
    let total = |on: bool| {
        rungs
            .iter()
            .filter(|(rung, _)| (**rung > 0) == on)
            .fold((0, 0), |sum, (_, value)| (sum.0 + value.0, sum.1 + value.1))
    };
    let mut rows = Vec::new();
    for (rung, value) in &rungs {
        let mut row = side(*value);
        row["rung"] = json!(rung);
        rows.push(row);
    }
    json!({
        "sandboxOff": side(total(false)),
        "sandboxOn": side(total(true)),
        "rungs": rows,
    })
}

/// The split for a live store, read from the timeline under `home`. Null when
/// there is no Guard home to read a timeline from or the counts cannot be read.
pub(super) fn report_split(
    connection: &Connection,
    home: &Path,
    window: &Window,
    exclude: &[String],
) -> Value {
    let entries = rung_timeline::read(home);
    split(connection, &entries, &window.since, &window.until)
        .map(|split| to_json(&split, exclude))
        .unwrap_or(Value::Null)
}

/// [`report_split`] over its own read-only handle on the store file.
pub(super) fn from_store(
    db: &Path,
    home: Option<&Path>,
    window: &Window,
    exclude: &[String],
) -> Value {
    let Some(home) = home else {
        return Value::Null;
    };
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(connection) = Connection::open_with_flags(db, flags) else {
        return Value::Null;
    };
    if connection.pragma_update(None, "query_only", true).is_err() {
        return Value::Null;
    }
    report_split(&connection, home, window, exclude)
}

pub(super) fn render(split: &Value) -> String {
    if split.is_null() {
        return String::new();
    }
    let line = |label: &str, row: &Value| {
        format!(
            "  {:<12} {:>8} calls {:>6} asks {:>8} per 1,000\n",
            label,
            row["toolCalls"],
            row["asks"],
            number(&row["asksPerThousandToolCalls"]),
        )
    };
    let mut text =
        "\nBy sandbox state (rung timeline; harnesses never switched count as off):\n".to_owned();
    text.push_str(&line("sandbox off", &split["sandboxOff"]));
    text.push_str(&line("sandbox on", &split["sandboxOn"]));
    for row in split["rungs"].as_array().into_iter().flatten() {
        text.push_str(&line(&format!("rung {}", row["rung"]), row));
    }
    text
}

#[cfg(test)]
#[path = "friction_metrics_rung_tests.rs"]
mod tests;
