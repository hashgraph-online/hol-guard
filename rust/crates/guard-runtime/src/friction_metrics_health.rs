//! The daemon's reads of the friction store: the contained-run line of its
//! health details (how many contained runs finished in the last seven days,
//! and how many of them the box may have broken), and the full friction
//! report the dashboard shows.
//!
//! A box-induced failure is a run that exited non-zero with at least one
//! denial recorded for the same run. The rate is over the runs whose denials
//! were captured; a platform that cannot capture them reports a null rate
//! instead of a misleading zero.

use std::path::Path;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};

use super::{query, report, share, store_time, Window, DEFAULT_DAYS, STORE_FILE};

/// The details body for the store under `guard_home`, or null when the store
/// is missing, held past `busy`, or cannot be read.
pub(crate) fn contained_runs(guard_home: &Path, now: DateTime<Utc>, busy: StdDuration) -> Value {
    open(guard_home, busy)
        .and_then(|connection| from_connection(&connection, now))
        .unwrap_or(Value::Null)
}

/// The friction report over the `days` before `now`, as the metrics command
/// prints it with `--json`, for the dashboard. None when the store is
/// missing, held past `busy`, or cannot be read.
pub(crate) fn friction_report(
    guard_home: &Path,
    now: DateTime<Utc>,
    days: i64,
    busy: StdDuration,
) -> Option<Value> {
    let connection = open(guard_home, busy)?;
    let window = Window {
        since: store_time(now - Duration::days(days)),
        until: store_time(now),
        days,
    };
    crate::sandbox_switch_cli::note_rungs(guard_home);
    let (counts, by_rung) = query::collect_with(&connection, &window, |connection| {
        Ok(super::rung::report_split(
            connection,
            guard_home,
            &window,
            &[],
        ))
    })
    .ok()?;
    let mut value = report(&counts, &window, &[]);
    super::snapshot::keep(&guard_home.join(STORE_FILE), guard_home, now);
    value["inWindow"]["byRung"] = by_rung;
    Some(value)
}

fn open(guard_home: &Path, busy: StdDuration) -> Option<Connection> {
    let path = guard_home.join(STORE_FILE);
    if !path.is_file() {
        return None;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let connection = Connection::open_with_flags(&path, flags).ok()?;
    if connection.busy_timeout(busy).is_err()
        || connection.pragma_update(None, "query_only", true).is_err()
    {
        return None;
    }
    Some(connection)
}

pub(super) fn from_connection(connection: &Connection, now: DateTime<Utc>) -> Option<Value> {
    let since = store_time(now - Duration::days(DEFAULT_DAYS));
    let runs = query::contained_runs(connection, &since, &store_time(now)).ok()?;
    let finished: u64 = runs.by_class.iter().map(|(_, n)| n).sum();
    Some(json!({
        "window_days": DEFAULT_DAYS,
        "finished": finished,
        "unfinished": runs.unfinished,
        "by_exit_class": runs
            .by_class
            .iter()
            .map(|(class, n)| ((*class).to_owned(), json!(n)))
            .collect::<serde_json::Map<String, Value>>(),
        "duration_p50_ms": runs.duration_p50_ms,
        "duration_p95_ms": runs.duration_p95_ms,
        "captured_runs": runs.captured,
        "box_induced_failures": runs.box_induced,
        "box_induced_failure_rate": share(runs.box_induced, runs.captured),
        "denials_by_operation": runs.denials_by_operation,
        "denials_by_path": runs.denials_by_path,
        "box_induced_network_denials_by_client": runs.box_induced_network_by_client,
    }))
}
