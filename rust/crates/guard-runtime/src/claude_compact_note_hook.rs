//! What Guard's SessionStart hook adds for Claude Code after a summary: the
//! notes of `claude_compact_note`, while the user has lean sessions on.
//!
//! The notes never get in the hook's way: anything that cannot be read
//! leaves the hook's own answer as it was.

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::claude_compact_note::Session;
use crate::claude_session_start::{context_output, parse_config};
use crate::harness_adapter::claude_lean::is_on;

/// Claude Code moves a hook's context past 10,000 characters to a file.
const LONGEST_CONTEXT: usize = 9_900;

/// The notes for the session `event` names, when it was just summed up and
/// lean sessions are on in the home of the hook `config` describes.
pub(crate) fn pending(event: &[u8], guard_home: Option<&Path>, config: &str) -> Option<String> {
    let transcript = summed_up(event)?;
    let home = parse_config(config)?.home_dir;
    let settings = Path::new(&home).join(".claude").join("settings.json");
    if !is_on(guard_home?, &settings) {
        return None;
    }
    let session = session(&transcript)?;
    // The job in progress goes first, so a cut only costs old messages.
    let notes: Vec<String> = [session.job_note(), session.messages_note()]
        .into_iter()
        .flatten()
        .collect();
    (!notes.is_empty()).then(|| notes.join("\n\n"))
}

/// `output`, the hook's answer, with `notes` after its own context.
pub(crate) fn added(output: String, notes: Option<&str>) -> String {
    notes
        .and_then(|notes| with_notes(&output, notes))
        .unwrap_or(output)
}

/// The transcript of the session an event says was just summed up.
fn summed_up(event: &[u8]) -> Option<PathBuf> {
    let event: Value = serde_json::from_slice(event).ok()?;
    if event.get("source").and_then(Value::as_str) != Some("compact") {
        return None;
    }
    Some(PathBuf::from(event.get("transcript_path")?.as_str()?))
}

fn session(path: &Path) -> Option<Session> {
    // A pipe or a device under that name would hold the hook up.
    if !path.is_absolute() || !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    Some(Session::read(BufReader::new(File::open(path).ok()?)))
}

fn with_notes(output: &str, notes: &str) -> Option<String> {
    let answer: Value = serde_json::from_str(output).ok()?;
    let answer = answer.get("hookSpecificOutput")?;
    let own = answer.get("additionalContext")?.as_str()?;
    Some(context_output(
        answer.get("hookEventName")?.as_str()?,
        shortened(&format!("{own}\n\n{notes}")),
    ))
}

/// As much of `text` as Claude Code keeps, counted as it counts.
fn shortened(text: &str) -> &str {
    let mut units = 0;
    for (at, character) in text.char_indices() {
        units += character.len_utf16();
        if units > LONGEST_CONTEXT {
            return &text[..at];
        }
    }
    text
}

#[cfg(test)]
#[path = "claude_compact_note_hook_tests.rs"]
mod tests;
