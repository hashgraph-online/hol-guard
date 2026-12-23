//! What a Codex chat still holds right after a summary, read from the user's
//! own recent chats.
//!
//! A summary cannot take out the instructions, the tools and the user's own
//! messages, so a chat goes on from some size. A summary limit near that size
//! makes Codex sum up again and again. Only token counts leave this module.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use regex::bytes::Regex;
use serde_json::Value;

use super::lines::read_lines;
use super::{now, seconds, sources, walk, CODEX};

#[cfg(test)]
#[path = "context_usage_meter_restart_tests.rs"]
mod tests;

const RECENT_DAYS: u64 = 30;
/// Chats read, newest first.
const CHATS: usize = 20;
/// Bytes read from the end of one chat. Long chats were summed up many times,
/// so the end holds the sizes that count now.
const TAIL: u64 = 16 << 20;
/// No further chat is opened after this long.
const BUDGET: Duration = Duration::from_millis(1_500);

/// The sizes one chat shows.
#[derive(Debug, Default, PartialEq, Eq)]
struct Sizes {
    /// Its largest first request after a summary.
    after_summary: Option<u64>,
    /// Its first request, when the whole record was read.
    first: Option<u64>,
}

/// The most tokens one of the user's recent Codex chats went on with after a
/// summary. Without any summary to go by, the largest first request: a chat
/// holds at least that much after one too.
pub(crate) fn largest_restart(home: &Path, codex_home: Option<&str>) -> Option<u64> {
    let codex_home = codex_home.map(str::trim).filter(|raw| !raw.is_empty());
    let [codex, _] = sources(home, &|name| {
        codex_home
            .filter(|_| name == "CODEX_HOME")
            .map(str::to_owned)
    });
    debug_assert_eq!(codex.harness, CODEX);
    let mut found = Vec::new();
    walk(&codex, &codex.root, 0, &mut found);
    let started = Instant::now();
    let sizes: Vec<Sizes> = newest(found, now())
        .iter()
        .take_while(|_| started.elapsed() < BUDGET)
        .map(|path| sizes(path, TAIL))
        .collect();
    let largest = |pick: fn(&Sizes) -> Option<u64>| sizes.iter().filter_map(pick).max();
    largest(|chat| chat.after_summary).or_else(|| largest(|chat| chat.first))
}

fn newest(found: Vec<PathBuf>, now: f64) -> Vec<PathBuf> {
    let cutoff = now - (RECENT_DAYS * 86_400) as f64;
    let mut dated: Vec<(f64, PathBuf)> = found
        .into_iter()
        .filter_map(|path| {
            let changed = seconds(std::fs::metadata(&path).ok()?.modified());
            (changed >= cutoff).then_some((changed, path))
        })
        .collect();
    dated.sort_by(|left, right| right.0.total_cmp(&left.0));
    dated.truncate(CHATS);
    dated.into_iter().map(|(_, path)| path).collect()
}

fn sizes(path: &Path, tail: u64) -> Sizes {
    let needles = Regex::new(r#""type":"(?:token_usage_record|compacted)""#).expect("literal");
    let start = std::fs::metadata(path).map_or(0, |meta| meta.len().saturating_sub(tail));
    let mut sizes = Sizes::default();
    let mut summed_up = false;
    // A start inside a line leaves half a record, which does not parse.
    let _ = read_lines(path, start, &needles, |line| {
        let Ok(record) = serde_json::from_slice::<Value>(line) else {
            return;
        };
        match record.get("type").and_then(Value::as_str) {
            Some("compacted") => summed_up = true,
            Some("token_usage_record") => {
                // OpenAI counts cached input inside `input_tokens`.
                let Some(size) = record
                    .pointer("/payload/usage/input_tokens")
                    .and_then(Value::as_u64)
                    .filter(|size| *size > 0)
                else {
                    return;
                };
                if start == 0 && sizes.first.is_none() && !summed_up {
                    sizes.first = Some(size);
                }
                if std::mem::take(&mut summed_up) {
                    sizes.after_summary = sizes.after_summary.max(Some(size));
                }
            }
            _ => {}
        }
    });
    sizes
}
