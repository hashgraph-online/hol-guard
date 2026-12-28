//! What Guard's SessionStart hook adds for Claude Code after a summary: the
//! notes of `claude_compact_note`, while the user has lean sessions on.
//!
//! The notes never get in the hook's way: anything that cannot be read
//! leaves the hook's own answer as it was.

use std::fs::File;
use std::io::{BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::claude_compact_note::{head, units, Session, MESSAGES_BUDGET};
use crate::claude_session_start::{context_output, parse_config};
use crate::harness_adapter::claude_lean::is_on;

/// Claude Code moves a hook's context past 10,000 characters to a file.
const LONGEST_CONTEXT: usize = 9_900;
/// Bytes read from the end of a transcript, to keep the hook quick.
const TAIL: u64 = 32 << 20;

/// The session `event` names, when it was just summed up and lean sessions
/// are on in the home of the hook `config` describes.
pub(crate) fn pending(event: &[u8], guard_home: Option<&Path>, config: &str) -> Option<Session> {
    let transcript = summed_up(event)?;
    let home = parse_config(config)?.home_dir;
    let settings = Path::new(&home).join(".claude").join("settings.json");
    if !is_on(guard_home?, &settings) {
        return None;
    }
    session(&transcript, TAIL)
}

/// `output`, the hook's answer, with the notes on `session` after its own
/// context.
pub(crate) fn added(output: String, session: Option<&Session>) -> String {
    session
        .and_then(|session| with_notes(&output, session))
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

fn session(path: &Path, tail: u64) -> Option<Session> {
    // A pipe or a device under that name would hold the hook up.
    let found = std::fs::metadata(path).ok()?;
    if !path.is_absolute() || !found.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    // A start inside a line leaves half a record, which does not parse.
    file.seek(SeekFrom::Start(found.len().saturating_sub(tail)))
        .ok()?;
    Some(Session::read(BufReader::new(file)))
}

fn with_notes(output: &str, session: &Session) -> Option<String> {
    let answer: Value = serde_json::from_str(output).ok()?;
    let answer = answer.get("hookSpecificOutput")?;
    let mut context = answer.get("additionalContext")?.as_str()?.to_owned();
    if let Some(job) = session.job_note() {
        context = format!("{context}\n\n{job}");
    }
    // The messages take what is left, so a tight fit costs the oldest ones.
    let room = LONGEST_CONTEXT.saturating_sub(units(&context) + 2);
    if let Some(messages) = session.messages_note(room.min(MESSAGES_BUDGET)) {
        context = format!("{context}\n\n{messages}");
    }
    Some(context_output(
        answer.get("hookEventName")?.as_str()?,
        head(&context, LONGEST_CONTEXT),
    ))
}

#[cfg(test)]
#[path = "claude_compact_note_hook_tests.rs"]
mod tests;
