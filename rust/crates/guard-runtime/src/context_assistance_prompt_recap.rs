//! Hands a Codex session its own closing answers back once Codex shortened
//! the chat to a summary. The summary keeps what the user wrote and drops
//! what the agent answered, so a finding from an earlier job is gone; asked
//! about it again, the agent searches for files that no longer exist, or
//! writes a placeholder. The answers stand in the session record Codex names
//! in the hook's `transcript_path`, and all of them together are short.
//!
//! The record also says whether a summary's answers were handed back: Codex
//! stores hook context as a developer message, so Guard's own line after the
//! last summary means there is nothing left to do. Nothing is kept between
//! prompts and nothing is written.
use super::{add_context, allowed, context_len, prompt_session, seen, takes_context, Session};
use crate::context_assistance_engine::project_context_on;
use crate::policy_store::PolicySnapshotStore;
use guard_contracts::GuardHookEnvelopeV2;
use serde::Deserialize;
use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Component, Path};
use std::sync::LazyLock;

/// How much of the record's end is read: about ten summaries of a long chat.
const TAIL_BYTES: u64 = 32 * 1024 * 1024;
/// The newest answers that are handed back, and their length together. Long
/// answers are cut to one common length first, so a short one stays whole.
const MAX_ANSWERS: usize = 32;
const MAX_CHARS: usize = 4_000;
/// Codex shows the model about this much of a hook's context. The answers
/// take what the code note left, and wait for the next prompt below the
/// smallest size that still says something.
const MAX_CONTEXT: usize = 9_800;
const MIN_CHARS: usize = 600;
const HEADER: &str = "HOL Guard: Codex shortened this chat to a summary.";
const LEAD: &str = " Your own closing answers from before that, oldest first, shortened. Use what they say; do not look it up again or ask for it:";

/// The answers a summary replaced and Guard has not handed back yet. What
/// earlier prompts of the session were shown went with the summary too, so
/// the session's memory of it starts over.
pub(super) fn lost(
    response: &Value,
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    store: &PolicySnapshotStore,
) -> Vec<String> {
    let payload = &envelope.raw_payload;
    if harness != "codex" || !takes_context(harness, payload) || !allowed(response) {
        return Vec::new();
    }
    let service = store.context_assistance();
    service.follow_saved_settings(store.guard_home());
    if !service.prompt_context_chosen() {
        return Vec::new();
    }
    let (Some(Session { root, app, id }), Some(record)) = (
        prompt_session(envelope, harness, store),
        payload.get("transcript_path").and_then(Value::as_str),
    ) else {
        return Vec::new();
    };
    if !project_context_on(store.guard_home(), &root, harness) {
        return Vec::new();
    }
    let answers = answers(Path::new(record), &id).unwrap_or_default();
    if !answers.is_empty() {
        seen::restarted(&app, &id);
    }
    answers
}

/// Adds the answers to the prompt's context, in the room that is left.
pub(super) fn hand_back(response: &mut Value, answers: &[String]) {
    let room = MAX_CONTEXT.saturating_sub(context_len(response));
    if let Some(text) = note(answers, room.min(MAX_CHARS)) {
        add_context(response, &text);
    }
}

/// The agent's closing answers from before the last summary in `record`,
/// oldest first, or `None` when no summary is waiting for them.
fn answers(record: &Path, session: &str) -> Option<Vec<String>> {
    let mut record = BufReader::new(open(record, session)?);
    let mut answers: Vec<String> = Vec::new();
    // Answers after the last summary: the chat still holds them.
    let mut since = 0;
    let mut waiting = false;
    let mut line = Vec::new();
    loop {
        line.clear();
        if record.read_until(b'\n', &mut line).ok()? == 0 {
            break;
        }
        if !may_matter(&line) {
            continue;
        }
        let Ok(Entry { kind, payload }) = serde_json::from_slice(&line) else {
            continue;
        };
        if kind == "compacted" {
            (waiting, since) = (true, 0);
        } else if payload.kind.as_deref() == Some("task_complete") {
            let answer = payload.last_agent_message.as_deref().map(tidy);
            if let Some(answer) = answer.filter(|answer| !answer.is_empty()) {
                answers.push(answer);
                since += 1;
            }
        } else if payload.role.as_deref() == Some("developer") {
            waiting = false;
        }
    }
    answers.truncate(answers.len() - since);
    answers.drain(..answers.len().saturating_sub(MAX_ANSWERS));
    waiting.then_some(answers)
}

/// The parts of one line of the record that say what it is.
#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    payload: Part,
}

#[derive(Default, Deserialize)]
struct Part {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    last_agent_message: Option<String>,
}

/// Whether a line may be a summary, a closing answer or Guard's own note,
/// told from its text so the rest of a large record is never parsed.
fn may_matter(line: &[u8]) -> bool {
    static KINDS: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        let header = regex::escape(HEADER);
        regex::bytes::Regex::new(&format!(
            r#""type":\s*"(?:compacted|task_complete)"|{header}"#
        ))
        .expect("record line pattern")
    });
    KINDS.is_match(line)
}

/// The end of the record, from a whole line on. Only a regular file that is
/// no link and carries the session's id in its name is a record of it.
fn open(record: &Path, session: &str) -> Option<File> {
    let name = record.file_name()?.to_str()?;
    let plain = record.is_absolute()
        && record.components().all(|part| part != Component::ParentDir)
        && session.len() >= 16
        && name.starts_with("rollout-")
        && name.ends_with(&format!("{session}.jsonl"));
    if !plain || !record.symlink_metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut file = File::open(record).ok()?;
    let start = (file.metadata().ok()?.len()).saturating_sub(TAIL_BYTES);
    if start > 0 {
        // One byte early, so a line that starts right at the tail is whole.
        file.seek(SeekFrom::Start(start - 1)).ok()?;
        let skipped = BufReader::new(&file).skip_until(b'\n').ok()? as u64;
        file.seek(SeekFrom::Start(start - 1 + skipped)).ok()?;
    }
    Some(file)
}

/// One answer on one line, links reduced to their names.
fn tidy(answer: &str) -> String {
    static LINK: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\[([^\]]*)\]\([^)]*\)").expect("link pattern"));
    let named = LINK.replace_all(answer, "$1");
    named.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The answers as one note of at most `room` bytes, cut to a common length
/// that lets all of them fit.
fn note(answers: &[String], room: usize) -> Option<String> {
    if answers.is_empty() || room < MIN_CHARS {
        return None;
    }
    let room = room - HEADER.len() - LEAD.len();
    let mut most = room;
    loop {
        let lines: Vec<String> = answers.iter().map(|answer| cut(answer, most)).collect();
        let size: usize = lines.iter().map(|line| line.len() + "\n- ".len()).sum();
        if size <= room {
            return Some(format!("{HEADER}{LEAD}\n- {}", lines.join("\n- ")));
        }
        most = most * 9 / 10;
    }
}

/// `answer` in at most `most` bytes.
fn cut(answer: &str, most: usize) -> String {
    if answer.len() <= most {
        return answer.to_owned();
    }
    let mut end = most.saturating_sub("…".len());
    while !answer.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", answer[..end].trim_end())
}

#[cfg(test)]
#[path = "context_assistance_prompt_recap_tests.rs"]
mod tests;
