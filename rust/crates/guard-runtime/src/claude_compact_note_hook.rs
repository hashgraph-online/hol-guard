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
    let (id, transcript) = summed_up(event)?;
    let claude = Path::new(&parse_config(config)?.home_dir).join(".claude");
    if !is_on(guard_home?, &claude.join("settings.json")) {
        return None;
    }
    session(own(&claude, &id, &transcript)?, TAIL)
}

/// `output`, the hook's answer, with the notes on `session` after its own
/// context.
pub(crate) fn added(output: String, session: Option<&Session>) -> String {
    session
        .and_then(|session| with_notes(&output, session))
        .unwrap_or(output)
}

/// The id and the transcript of the session an event says was just summed up.
fn summed_up(event: &[u8]) -> Option<(String, PathBuf)> {
    let event: Value = serde_json::from_slice(event).ok()?;
    if event.get("source").and_then(Value::as_str) != Some("compact") {
        return None;
    }
    let text = |key: &str| event.get(key)?.as_str();
    Some((
        text("session_id")?.to_owned(),
        PathBuf::from(text("transcript_path")?),
    ))
}

/// Opens `transcript` if it is where Claude Code keeps the session `id` of
/// this home: `projects/<project>/<id>.jsonl`. The user may keep `projects`
/// itself behind a link; no link below it may lead elsewhere.
fn own(claude: &Path, id: &str, transcript: &Path) -> Option<File> {
    let projects = claude.join("projects").canonicalize().ok()?;
    let found = transcript.canonicalize().ok()?;
    let expected = transcript.is_absolute()
        && found.file_name()?.to_str()? == format!("{id}.jsonl")
        && found.parent()?.parent()? == projects;
    let file = expected.then(|| open_no_follow(&found).ok())??;
    // A pipe or a device under that name would hold the hook up.
    file.metadata().ok()?.is_file().then_some(file)
}

fn open_no_follow(path: &Path) -> std::io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

fn session(mut file: File, tail: u64) -> Option<Session> {
    let size = file.metadata().ok()?.len();
    // A start inside a line leaves half a record, which does not parse.
    file.seek(SeekFrom::Start(size.saturating_sub(tail))).ok()?;
    Some(Session::read(BufReader::new(file)))
}

fn with_notes(output: &str, session: &Session) -> Option<String> {
    let answer: Value = serde_json::from_str(output).ok()?;
    let answer = answer.get("hookSpecificOutput")?;
    let mut context = answer.get("additionalContext")?.as_str()?.to_owned();
    let room = |context: &str| LONGEST_CONTEXT.saturating_sub(units(context) + 2);
    // The edits are in the files; what the user said is nowhere else.
    let said = session
        .messages_note(MESSAGES_BUDGET.min(room(&context)))
        .map_or(0, |messages| units(&messages) + 2);
    if let Some(job) = session.job_note(room(&context).saturating_sub(said)) {
        context = format!("{context}\n\n{job}");
    }
    // The messages take all that is left, so a tight fit costs the oldest.
    if let Some(messages) = session.messages_note(room(&context)) {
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
