//! Daily snapshots of the `hol-guard metrics` counts, kept outside the store.
//!
//! Maintenance prunes receipts, asks and activity, so a long window read from
//! the store is only partly covered. `metrics --snapshot` writes one line per
//! finished UTC day, for each day the store still holds completely, with the
//! tool calls and asks per harness and rung. Counts of a finished day only
//! add up and never change, so a line is written once and kept. Nothing here
//! prunes it but the length cap. `metrics --from-snapshots` reports a window
//! from these lines alone and says whether every day of it is held.
//!
//! A line holds a day, harness names, rung numbers and counts: no command
//! text, path or identifier.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, NaiveDate, Utc};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};

use super::query::Retained;
use super::{per_thousand, query, rung, store_time, Options, Window, SCHEMA};
use crate::rung_timeline;

pub(crate) const FILE: &str = "metrics-snapshots-v1.jsonl";
/// The UTC day of the last automatic pass, so a pass that saves nothing is
/// still not repeated by every read of that day.
const ATTEMPT_FILE: &str = "metrics-snapshot-attempt-v1.txt";

/// How many finished days back a snapshot run looks.
const HORIZON_DAYS: i64 = 90;
/// A receipt is stamped before it waits for the store's write gate, so a
/// finished day is snapshotted only this long after it ends: later than any
/// write that was already waiting.
const FINALIZE_GRACE_MINUTES: i64 = 60;
/// The most days the file keeps.
const MAX_DAYS: usize = 3_660;
const MAX_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Row {
    pub(super) harness: String,
    pub(super) rung: u8,
    pub(super) calls: u64,
    pub(super) asks: u64,
}

pub(super) type Held = BTreeMap<String, Vec<Row>>;

fn path(home: &Path) -> PathBuf {
    home.join(FILE)
}

fn parse_row(value: &Value) -> Option<Row> {
    let harness = value.get("harness")?.as_str()?;
    let rung = value.get("rung")?.as_u64().filter(|rung| *rung <= 4)?;
    if harness.is_empty() || harness.len() > 64 {
        return None;
    }
    Some(Row {
        harness: harness.to_owned(),
        rung: rung as u8,
        calls: value.get("toolCalls")?.as_u64()?,
        asks: value.get("asks")?.as_u64()?,
    })
}

/// The days held, from lines that parse; a bad line is skipped.
pub(super) fn read_held(home: &Path) -> Held {
    let file = path(home);
    let mut held = Held::new();
    if !std::fs::symlink_metadata(&file).is_ok_and(|metadata| metadata.is_file()) {
        return held;
    }
    let mut text = String::new();
    let opened = std::fs::File::open(&file)
        .and_then(|handle| handle.take(MAX_BYTES).read_to_string(&mut text));
    if opened.is_err() {
        return held;
    }
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let (Some(day), Some(rows)) = (
            value.get("day").and_then(Value::as_str),
            value.get("rows").and_then(Value::as_array),
        ) else {
            continue;
        };
        if NaiveDate::parse_from_str(day, "%Y-%m-%d").is_err() {
            continue;
        }
        let rows: Option<Vec<Row>> = rows.iter().map(parse_row).collect();
        if let Some(rows) = rows {
            held.insert(day.to_owned(), rows);
        }
    }
    held
}

fn save(home: &Path, held: &Held) -> std::io::Result<()> {
    let mut text = String::new();
    for (day, rows) in held.iter().skip(held.len().saturating_sub(MAX_DAYS)) {
        let rows: Vec<Value> = rows
            .iter()
            .map(|row| {
                json!({"harness": row.harness, "rung": row.rung,
                       "toolCalls": row.calls, "asks": row.asks})
            })
            .collect();
        text.push_str(&json!({"day": day, "rows": rows}).to_string());
        text.push('\n');
    }
    let mut file = tempfile::NamedTempFile::new_in(home)?;
    file.write_all(text.as_bytes())?;
    file.persist(path(home))
        .map(|_| ())
        .map_err(|error| error.error)
}

/// True when the store still holds every table back to before `since`. An
/// empty table proves nothing: a store with no receipts, or whose approvals
/// maintenance may have emptied, cannot show the day was ever held, so a
/// retained receipt and a retained resolved ask older than the day are both
/// needed.
fn complete(retained: &Retained, since: &str) -> bool {
    let reaches = |oldest: &Option<String>| oldest.as_deref().is_some_and(|from| from <= since);
    reaches(&retained.receipts_from)
        && reaches(&retained.asks_pruned_to)
        && [&retained.activity_from, &retained.events_from]
            .into_iter()
            .flatten()
            .all(|oldest| oldest.as_str() <= since)
}

/// What a snapshot run did.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Written {
    pub(super) written: usize,
    pub(super) incomplete: usize,
    pub(super) held: usize,
}

/// Snapshot each finished day of the last [`HORIZON_DAYS`] that is not held
/// yet and that the store still holds completely.
pub(super) fn write(db: &Path, home: &Path, now: DateTime<Utc>) -> Result<Written, &'static str> {
    if !db.is_file() {
        return Err("guard_store_unavailable");
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection =
        Connection::open_with_flags(db, flags).map_err(|_| "guard_store_unavailable")?;
    connection
        .pragma_update(None, "query_only", true)
        .map_err(|_| "guard_store_unavailable")?;
    let entries = rung_timeline::read(home);
    let mut held = read_held(home);
    let (mut written, mut incomplete) = (0, 0);
    for back in 1..=HORIZON_DAYS {
        let day = now.date_naive() - Duration::days(back);
        let key = day.format("%Y-%m-%d").to_string();
        if held.contains_key(&key) {
            continue;
        }
        let Some(start) = day.and_hms_opt(0, 0, 0).map(|time| time.and_utc()) else {
            continue;
        };
        let window = Window {
            since: store_time(start),
            until: store_time(start + Duration::days(1)),
            days: 1,
        };
        // A day ends before its last write may have landed.
        if start + Duration::days(1) + Duration::minutes(FINALIZE_GRACE_MINUTES) > now {
            continue;
        }
        // The retention check and the counts it certifies come from one
        // snapshot of the store, so pruning cannot lower a certified day.
        let (counts, split) = query::collect_with(&connection, &window, |connection| {
            rung::split(connection, &entries, &window.since, &window.until)
        })
        .map_err(|_| "guard_store_query_failed")?;
        if !complete(&counts.retained, &window.since) {
            incomplete += 1;
            continue;
        }
        let rows = split
            .into_iter()
            .map(|((harness, rung), (calls, asks))| Row {
                harness,
                rung,
                calls,
                asks,
            })
            .collect();
        held.insert(key, rows);
        written += 1;
    }
    if written > 0 {
        save(home, &held).map_err(|_| "metrics_snapshot_write_failed")?;
    }
    Ok(Written {
        written,
        incomplete,
        held: held.len(),
    })
}

/// Keep the snapshots current as a side effect of reading the report, so no
/// one has to schedule `--snapshot`: at most one pass a UTC day, whether or
/// not it saved anything, none once yesterday is held, and none until the
/// finished day is past its grace. A failure never reaches the report it rode
/// along on. `--snapshot` stays available to retry.
pub(super) fn keep(db: &Path, home: &Path, now: DateTime<Utc>) {
    let today = now.date_naive();
    let ended = today.and_hms_opt(0, 0, 0).map(|time| time.and_utc());
    if ended.is_none_or(|ended| now < ended + Duration::minutes(FINALIZE_GRACE_MINUTES)) {
        return;
    }
    let today = today.format("%Y-%m-%d").to_string();
    let marker = home.join(ATTEMPT_FILE);
    if std::fs::read_to_string(&marker).is_ok_and(|text| text.trim() == today) {
        return;
    }
    let yesterday = (now.date_naive() - Duration::days(1))
        .format("%Y-%m-%d")
        .to_string();
    if read_held(home).contains_key(&yesterday) {
        return;
    }
    // A home that cannot record the attempt cannot hold a snapshot either.
    if !note_attempt(home, &today) {
        return;
    }
    let _ = write(db, home, now);
}

fn note_attempt(home: &Path, day: &str) -> bool {
    tempfile::NamedTempFile::new_in(home)
        .and_then(|mut file| {
            writeln!(file, "{day}")?;
            file.persist(home.join(ATTEMPT_FILE)).map_err(|e| e.error)
        })
        .is_ok()
}

/// The report for `window` read from the days held under `home`. The window
/// is whole UTC days: it ends at the start of the day `window.until` falls on.
pub(super) fn report(home: &Path, window: &Window, exclude: &[String]) -> Value {
    let end = DateTime::parse_from_rfc3339(&window.until)
        .map(|until| until.with_timezone(&Utc).date_naive())
        .unwrap_or(NaiveDate::MIN);
    let held = read_held(home);
    let (mut split, mut days_held) = (rung::Split::new(), 0_i64);
    for back in 1..=window.days {
        let key = (end - Duration::days(back)).format("%Y-%m-%d").to_string();
        let Some(rows) = held.get(&key) else {
            continue;
        };
        days_held += 1;
        for row in rows {
            let slot = split.entry((row.harness.clone(), row.rung)).or_default();
            slot.0 += row.calls;
            slot.1 += row.asks;
        }
    }
    let (mut calls, mut asks) = (0_u64, 0_u64);
    for ((harness, _), (day_calls, day_asks)) in &split {
        if !exclude.contains(harness) {
            calls += day_calls;
            asks += day_asks;
        }
    }
    json!({
        "schema": SCHEMA,
        "status": "ok",
        "source": "snapshots",
        "window": {
            "since": (end - Duration::days(window.days)).format("%Y-%m-%d").to_string(),
            "until": end.format("%Y-%m-%d").to_string(),
            "days": window.days,
        },
        "retention": {
            "daysExpected": window.days,
            "daysHeld": days_held,
            "windowFullyRetained": window.days > 0 && days_held == window.days,
        },
        "inWindow": {
            "toolCalls": calls,
            "asks": asks,
            "asksPerThousandToolCalls": per_thousand(asks, calls),
            "excludedHarnesses": exclude,
            "byRung": rung::to_json(&split, exclude),
        },
    })
}

fn render(report: &Value) -> String {
    let win = &report["inWindow"];
    let mut text = format!(
        "Guard friction report from daily snapshots, {} to {} ({} days)\n\n\
Held {} of {} days{}\n\
Window: {} asks, {} tool calls, {} asks per 1,000\n",
        report["window"]["since"].as_str().unwrap_or(""),
        report["window"]["until"].as_str().unwrap_or(""),
        report["window"]["days"],
        report["retention"]["daysHeld"],
        report["retention"]["daysExpected"],
        if report["retention"]["windowFullyRetained"] == json!(true) {
            ""
        } else {
            " (incomplete: the rates cover only the days held)"
        },
        win["asks"],
        win["toolCalls"],
        super::number(&win["asksPerThousandToolCalls"]),
    );
    text.push_str(&rung::render(&win["byRung"]));
    text
}

/// `metrics --snapshot` and `metrics --from-snapshots`.
pub(super) fn execute(
    options: &Options,
    window: &Window,
    now: DateTime<Utc>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    if options.snapshot && options.from_snapshots {
        let _ = writeln!(
            err,
            "hol-guard metrics: error: choose --snapshot or --from-snapshots"
        );
        return 2;
    }
    let Some(home) = options.guard_home.as_deref().map(Path::new) else {
        return super::unavailable(out, err, options.json, "guard_home_required");
    };
    if options.from_snapshots {
        let report = report(home, window, &options.exclude);
        let _ = if options.json {
            writeln!(out, "{report}")
        } else {
            out.write_all(render(&report).as_bytes())
        };
        return 0;
    }
    // A store named by `--db` may come from another install, and its days would
    // be written into this home's history.
    if options.db.is_some() {
        return super::unavailable(
            out,
            err,
            options.json,
            "snapshot_reads_the_guard_home_store",
        );
    }
    let Some(db) = super::store_path(options) else {
        return super::unavailable(out, err, options.json, "guard_store_unavailable");
    };
    match write(&db, home, now) {
        Ok(done) => {
            let _ = if options.json {
                writeln!(
                    out,
                    "{}",
                    json!({"schema": SCHEMA, "status": "ok", "snapshot": {
                        "daysWritten": done.written,
                        "daysSkippedIncomplete": done.incomplete,
                        "daysHeld": done.held,
                    }})
                )
            } else {
                writeln!(
                    out,
                    "Snapshot: {} days written, {} skipped because the store no longer holds \
them completely, {} days held.",
                    done.written, done.incomplete, done.held
                )
            };
            0
        }
        Err(code) => super::unavailable(out, err, options.json, code),
    }
}

#[cfg(test)]
#[path = "friction_metrics_snapshot_tests.rs"]
mod tests;
