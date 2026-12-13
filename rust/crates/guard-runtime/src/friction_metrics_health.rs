//! The contained-run line of the daemon's health details: how many contained
//! runs finished in the last seven days, and how many of them the box may
//! have broken.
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

use super::{query, share, store_time, DEFAULT_DAYS, STORE_FILE};

/// The details body for the store under `guard_home`, or null when the store
/// is missing, held past `busy`, or cannot be read.
pub(crate) fn contained_runs(guard_home: &Path, now: DateTime<Utc>, busy: StdDuration) -> Value {
    let path = guard_home.join(STORE_FILE);
    if !path.is_file() {
        return Value::Null;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(connection) = Connection::open_with_flags(&path, flags) else {
        return Value::Null;
    };
    if connection.busy_timeout(busy).is_err()
        || connection.pragma_update(None, "query_only", true).is_err()
    {
        return Value::Null;
    }
    from_connection(&connection, now).unwrap_or(Value::Null)
}

pub(super) fn from_connection(connection: &Connection, now: DateTime<Utc>) -> Option<Value> {
    let since = store_time(now - Duration::days(DEFAULT_DAYS));
    let runs = query::contained_runs(connection, &since, &store_time(now)).ok()?;
    let finished: u64 = runs.by_class.iter().map(|(_, n)| n).sum();
    Some(json!({
        "window_days": DEFAULT_DAYS,
        "finished": finished,
        "unfinished": runs.unfinished,
        "captured_runs": runs.captured,
        "box_induced_failures": runs.box_induced,
        "box_induced_failure_rate": share(runs.box_induced, runs.captured),
    }))
}
