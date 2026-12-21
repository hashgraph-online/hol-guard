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
//! It records where a harness stands when a switch verb runs, and when a
//! metrics or status read finds its rung has moved (the box self-check
//! passing or failing). A harness with no lines here is counted at rung 0.
//!
//! The file stays small without losing history: once it passes
//! [`COMPACT_BYTES`], a line that repeats the rung its harness already held is
//! dropped (it changes nothing), and past [`KEEP_ENTRIES`] lines the oldest go
//! with one line per harness left at the cut that carries its rung forward.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};

pub(crate) const FILE: &str = "rung-timeline-v1.jsonl";

/// A file longer than this was not kept by the switch; only its last
/// [`MAX_BYTES`] are read, so the newest transitions are never the ones lost.
const MAX_BYTES: u64 = 4 * 1024 * 1024;
const COMPACT_BYTES: u64 = 512 * 1024;
const KEEP_ENTRIES: usize = 5_000;
const LOCK_FILE: &str = ".rung-timeline-v1.lock";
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
    // One writer at a time, so a compaction never drops a line appended
    // while it rewrites.
    let Some(_lock) = lock(home) else {
        return false;
    };
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options
        .open(&file)
        .and_then(|mut handle| writeln!(handle, "{line}"))
        .is_ok();
    if written && std::fs::metadata(&file).is_ok_and(|metadata| metadata.len() > COMPACT_BYTES) {
        compact(home);
    }
    written
}

fn lock(home: &Path) -> Option<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(home.join(LOCK_FILE)).ok()?;
    fs2::FileExt::lock_exclusive(&file).ok()?;
    Some(file)
}

/// Rewrite the file without lines that repeat a rung, and past
/// [`KEEP_ENTRIES`] without the oldest ones, leaving each harness one carry-in
/// line at the cut. Best effort: a file that cannot be rewritten is left as it is.
fn compact(home: &Path) {
    // A timeline that cannot be read is left alone, never rewritten from
    // what looks like an empty history.
    let Ok(entries) = try_read(home) else {
        return;
    };
    let entries = condensed(entries);
    let mut text = String::new();
    for entry in &entries {
        text.push_str(&format!("{}\n", line_of(entry)));
    }
    let staged = tempfile::NamedTempFile::new_in(home).and_then(|mut file| {
        file.write_all(text.as_bytes())?;
        file.persist(path(home)).map_err(|error| error.error)
    });
    let _ = staged;
}

fn line_of(entry: &Entry) -> Value {
    json!({"at": entry.at, "harness": entry.harness, "rung": entry.rung})
}

/// `entries` (oldest first) without the lines that repeat a harness's rung and
/// at most [`KEEP_ENTRIES`] long, with carry-in lines for what the cut dropped.
fn condensed(entries: Vec<Entry>) -> Vec<Entry> {
    let mut standing: std::collections::BTreeMap<String, u8> = std::collections::BTreeMap::new();
    let mut changes = Vec::new();
    for entry in entries {
        if standing
            .insert(entry.harness.clone(), entry.rung)
            .unwrap_or(0)
            != entry.rung
        {
            changes.push(entry);
        }
    }
    if changes.len() <= KEEP_ENTRIES {
        return changes;
    }
    let cut = changes.len() - KEEP_ENTRIES;
    let kept = changes.split_off(cut);
    let at = kept[0].at.clone();
    let mut carried: std::collections::BTreeMap<String, u8> = std::collections::BTreeMap::new();
    for entry in changes {
        carried.insert(entry.harness, entry.rung);
    }
    let mut result: Vec<Entry> = carried
        .into_iter()
        .map(|(harness, rung)| Entry {
            at: at.clone(),
            harness,
            rung,
        })
        .collect();
    result.extend(kept);
    result
}

/// Every well-formed line, oldest first. Lines that do not parse are skipped.
pub(crate) fn read(home: &Path) -> Vec<Entry> {
    try_read(home).unwrap_or_default()
}

/// [`read`], with a file that is there and cannot be read reported as an error.
fn try_read(home: &Path) -> std::io::Result<Vec<Entry>> {
    let file = path(home);
    if !std::fs::symlink_metadata(&file).is_ok_and(|metadata| metadata.is_file()) {
        return Ok(Vec::new());
    }
    let mut text = String::new();
    std::fs::File::open(&file).and_then(|mut handle| {
        // A file past the cap keeps its newest lines: the first, partial,
        // line of the tail is dropped.
        let length = handle.metadata()?.len();
        if length > MAX_BYTES {
            handle.seek(SeekFrom::Start(length - MAX_BYTES))?;
        }
        let mut bytes = Vec::new();
        handle.take(MAX_BYTES).read_to_end(&mut bytes)?;
        text = String::from_utf8_lossy(&bytes).into_owned();
        if length > MAX_BYTES {
            text = text
                .split_once('\n')
                .map(|(_, rest)| rest.to_owned())
                .unwrap_or_default();
        }
        Ok(())
    })?;
    let mut entries: Vec<Entry> = text.lines().filter_map(parse_line).collect();
    entries.sort_by(|a, b| a.at.cmp(&b.at));
    Ok(entries)
}

/// The rung of `harness` at its latest line, 0 when it has none.
pub(crate) fn latest(home: &Path, harness: &str) -> u8 {
    read(home)
        .into_iter()
        .rfind(|entry| entry.harness == harness)
        .map_or(0, |entry| entry.rung)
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
