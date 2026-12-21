//! The rung timeline: one line each time `hol-guard sandbox on` or `off`
//! changes where a harness stands on the rollout ladder (ADR 0034).
//!
//! Hook receipts and approval requests do not carry a rung, and their
//! schemas are hash-committed, so `hol-guard metrics` works out the rung of
//! a receipt or an ask from this file: the rung of a harness at a time is
//! the rung of its latest line at or before that time, and rung 0 before its
//! first line. The file holds a harness name, a rung number and a timestamp
//! per line, nothing else.
//!
//! It records the switch verbs only. A harness turned on some other way has
//! no lines here and is counted at rung 0.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};

pub(crate) const FILE: &str = "rung-timeline-v1.jsonl";

/// A longer file than this was not written by the switch; its tail is not
/// read.
const MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RUNG: u64 = 4;

/// One change of rung, with `at` in the store's timestamp form so it
/// compares with store times as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) at: String,
    pub(crate) harness: String,
    pub(crate) rung: u8,
}

pub(crate) fn path(home: &Path) -> PathBuf {
    home.join(FILE)
}

/// Record that `harness` now stands on `rung`. A record that cannot be
/// written is reported to the caller, which treats it as best effort: the
/// switch has already happened and the report only loses its split.
pub(crate) fn append(home: &Path, harness: &str, rung: u8) -> bool {
    append_at(home, harness, rung, Utc::now())
}

pub(crate) fn append_at(home: &Path, harness: &str, rung: u8, at: DateTime<Utc>) -> bool {
    let file = path(home);
    if std::fs::symlink_metadata(&file).is_ok_and(|metadata| !metadata.is_file()) {
        return false;
    }
    let line = json!({
        "at": at.to_rfc3339_opts(SecondsFormat::Micros, false),
        "harness": harness,
        "rung": rung,
    });
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(&file)
        .and_then(|mut handle| writeln!(handle, "{line}"))
        .is_ok()
}

/// Every well-formed line, oldest first. Lines that do not parse are skipped.
pub(crate) fn read(home: &Path) -> Vec<Entry> {
    let file = path(home);
    if !std::fs::symlink_metadata(&file).is_ok_and(|metadata| metadata.is_file()) {
        return Vec::new();
    }
    let mut text = String::new();
    let read = std::fs::File::open(&file)
        .and_then(|handle| handle.take(MAX_BYTES).read_to_string(&mut text));
    if read.is_err() {
        return Vec::new();
    }
    let mut entries: Vec<Entry> = text.lines().filter_map(parse_line).collect();
    entries.sort_by(|a, b| a.at.cmp(&b.at));
    entries
}

fn parse_line(line: &str) -> Option<Entry> {
    let value: Value = serde_json::from_str(line).ok()?;
    let at = value.get("at")?.as_str()?;
    let harness = value.get("harness")?.as_str()?;
    let rung = value
        .get("rung")?
        .as_u64()
        .filter(|rung| *rung <= MAX_RUNG)?;
    if harness.is_empty() || harness.len() > 64 || DateTime::parse_from_rfc3339(at).is_err() {
        return None;
    }
    // Normalise to UTC so text comparison with store times is sound.
    let at = DateTime::parse_from_rfc3339(at)
        .ok()?
        .with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::Micros, false);
    Some(Entry {
        at,
        harness: harness.to_owned(),
        rung: rung as u8,
    })
}

#[cfg(test)]
#[path = "rung_timeline_tests.rs"]
mod tests;
