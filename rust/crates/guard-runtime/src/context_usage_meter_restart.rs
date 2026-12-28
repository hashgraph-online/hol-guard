//! What a Codex or Claude Code chat still holds right after a summary, read from the user's
//! own recent chats.
//!
//! A summary cannot take out the instructions, the tools and the user's own
//! messages, so a chat goes on from some size. A summary limit near that size
//! makes the app sum up again and again. Only token counts leave this module.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use regex::bytes::Regex;
use serde_json::Value;

use super::{now, seconds, sources, Source, CODEX, MAX_DEPTH};

#[cfg(test)]
#[path = "context_usage_meter_restart_tests.rs"]
mod tests;

const RECENT_DAYS: u64 = 30;
/// Chats read, newest first.
const CHATS: usize = 20;
/// Bytes read from the end of one chat. Long chats were summed up many times,
/// so the end holds the sizes that count now.
const TAIL: u64 = 16 << 20;
/// Bytes read from the start of a longer chat for its first request, which
/// comes after the instructions and the first message with its pictures.
const HEAD: u64 = 4 << 20;
/// Finding and reading the chats stops after this long, with what is known by
/// then. The command and the page wait for the answer.
const BUDGET: Duration = Duration::from_millis(1_500);

/// The sizes one chat shows.
#[derive(Debug, Default, PartialEq, Eq)]
struct Sizes {
    /// Its largest first request after a summary.
    after_summary: Option<u64>,
    /// Its first request, unless a summary came before it.
    first: Option<u64>,
}

/// The most tokens one of the user's recent Codex chats went on with after a
/// summary. Without any summary to go by, the largest first request: a chat
/// holds at least that much after one too.
pub(crate) fn largest_restart(home: &Path, codex_home: Option<&str>) -> Option<u64> {
    largest_before(home, codex_home, Instant::now() + BUDGET)
}

fn largest_before(home: &Path, codex_home: Option<&str>, deadline: Instant) -> Option<u64> {
    let codex_home = codex_home.map(str::trim).filter(|raw| !raw.is_empty());
    let [codex, _] = sources(home, &|name| {
        codex_home
            .filter(|_| name == "CODEX_HOME")
            .map(str::to_owned)
    });
    debug_assert_eq!(codex.harness, CODEX);
    largest_of(&codex, deadline)
}

/// [`largest_restart`] for the user's recent Claude Code sessions.
pub(crate) fn largest_claude_restart(home: &Path, claude_home: Option<&str>) -> Option<u64> {
    let claude_home = claude_home.map(str::trim).filter(|raw| !raw.is_empty());
    let [_, claude] = sources(home, &|name| {
        claude_home
            .filter(|_| name == "CLAUDE_CONFIG_DIR")
            .map(str::to_owned)
    });
    largest_of(&claude, Instant::now() + BUDGET)
}

fn largest_of(source: &Source, deadline: Instant) -> Option<u64> {
    let sizes: Vec<Sizes> = newest(source, now(), deadline)
        .iter()
        .map(|path| sizes(path, TAIL, deadline))
        .collect();
    let largest = |pick: fn(&Sizes) -> Option<u64>| sizes.iter().filter_map(pick).max();
    largest(|chat| chat.after_summary).or_else(|| largest(|chat| chat.first))
}

fn newest(source: &Source, now: f64, deadline: Instant) -> Vec<PathBuf> {
    let cutoff = now - (RECENT_DAYS * 86_400) as f64;
    let mut dated = Vec::new();
    find(source, &source.root, 0, deadline, &mut |path| {
        let changed = std::fs::metadata(&path).map(|meta| seconds(meta.modified()));
        if let Some(changed) = changed.ok().filter(|changed| *changed >= cutoff) {
            dated.push((changed, path));
        }
    });
    dated.sort_by(|left, right| right.0.total_cmp(&left.0));
    dated.truncate(CHATS);
    dated.into_iter().map(|(_, path)| path).collect()
}

/// Calls `found` with each chat below `dir`. Folders and files are named by
/// date, so going backwards meets the newest before the deadline.
fn find(
    source: &Source,
    dir: &Path,
    depth: usize,
    deadline: Instant,
    found: &mut impl FnMut(PathBuf),
) {
    let Ok(listing) = std::fs::read_dir(dir) else {
        return;
    };
    let in_time = |_: &_| Instant::now() < deadline;
    let mut items: Vec<_> = listing.flatten().take_while(in_time).collect();
    items.sort_by_key(|item| std::cmp::Reverse(item.file_name()));
    for item in items.into_iter().take_while(in_time) {
        let Ok(kind) = item.file_type() else {
            continue;
        };
        if kind.is_dir() {
            // The logs of sub-agents would crowd out the sessions themselves.
            if depth < MAX_DEPTH && item.file_name() != "subagents" {
                find(source, &item.path(), depth + 1, deadline, found);
            }
        } else if source.wants(&item.file_name().to_string_lossy()) {
            found(item.path());
        }
    }
}

fn sizes(path: &Path, tail: u64, deadline: Instant) -> Sizes {
    let start = std::fs::metadata(path).map_or(0, |meta| meta.len().saturating_sub(tail));
    let mut sizes = Sizes::default();
    let mut summed_up = false;
    // A start inside a line leaves half a record, which does not parse.
    let _ = records(path, start..start + tail, deadline, |record| {
        match record {
            Record::Summary => summed_up = true,
            Record::Request(size) => {
                if start == 0 && sizes.first.is_none() && !summed_up {
                    sizes.first = Some(size);
                }
                if std::mem::take(&mut summed_up) {
                    sizes.after_summary = sizes.after_summary.max(Some(size));
                }
            }
        }
        true
    });
    // The end of a longer chat does not show how it started.
    if start > 0 && sizes.after_summary.is_none() {
        let _ = records(path, 0..HEAD, deadline, |record| {
            if let Record::Request(size) = record {
                sizes.first = Some(size);
            }
            false
        });
    }
    sizes
}

/// What a chat's record says about its size.
enum Record {
    Summary,
    /// The tokens one request sent.
    Request(u64),
}

/// Calls `next` with the records in the `span` of bytes until it returns
/// false or the deadline is over.
fn records(
    path: &Path,
    span: std::ops::Range<u64>,
    deadline: Instant,
    mut next: impl FnMut(Record) -> bool,
) -> std::io::Result<()> {
    let needles = Regex::new(
        r#""type":"(?:token_usage_record|compacted|assistant)"|"subtype":"compact_boundary""#,
    )
    .expect("literal");
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(span.start))?;
    let mut text = BufReader::with_capacity(1 << 18, file.take(span.end - span.start));
    let mut line = Vec::new();
    while Instant::now() < deadline && text.read_until(b'\n', &mut line)? > 0 {
        let record = needles
            .is_match(&line)
            .then(|| read_record(&line))
            .flatten();
        if record.is_some_and(|record| !next(record)) {
            break;
        }
        line.clear();
    }
    Ok(())
}

fn read_record(line: &[u8]) -> Option<Record> {
    let record: Value = serde_json::from_slice(line).ok()?;
    match record.get("type").and_then(Value::as_str)? {
        "compacted" => Some(Record::Summary),
        // A sub-agent's requests say nothing about the session's own size.
        _ if record.get("isSidechain") == Some(&Value::Bool(true)) => None,
        "system" => (record.get("subtype")? == "compact_boundary").then_some(Record::Summary),
        // Anthropic counts cached input apart from `input_tokens`.
        "assistant" => {
            let usage = record.pointer("/message/usage")?;
            let size = [
                "input_tokens",
                "cache_creation_input_tokens",
                "cache_read_input_tokens",
            ]
            .iter()
            .filter_map(|key| usage.get(*key)?.as_u64())
            .sum();
            (size > 0).then_some(Record::Request(size))
        }
        // OpenAI counts cached input inside `input_tokens`.
        "token_usage_record" => record
            .pointer("/payload/usage/input_tokens")
            .and_then(Value::as_u64)
            .filter(|size| *size > 0)
            .map(Record::Request),
        _ => None,
    }
}
