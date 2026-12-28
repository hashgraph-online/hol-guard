//! Claude Code's SessionStart hook after a summary: prints one part of
//! `claude_compact_note` as context for the session that was summed up.
//!
//! It runs beside the session, never in its way: anything it cannot read
//! prints nothing and still exits zero.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;

use serde_json::{json, Value};

use crate::claude_compact_note::Session;

/// argv mode that selects this lane, after `claude-hook-bridge`.
pub(crate) const MODE: &str = "compact-note";
const LARGEST_EVENT: u64 = 1024 * 1024;

/// Each part is its own hook, since Claude Code cuts each hook's context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    Messages,
    Job,
}

impl Part {
    pub(crate) fn named(name: &str) -> Option<Self> {
        match name {
            "messages" => Some(Self::Messages),
            "job" => Some(Self::Job),
            _ => None,
        }
    }
}

pub(crate) fn run(part: Part) {
    let mut event = Vec::new();
    let read = io::stdin()
        .lock()
        .take(LARGEST_EVENT)
        .read_to_end(&mut event);
    if read.is_ok() {
        if let Some(answer) = answer(part, &event) {
            let _ = writeln!(io::stdout().lock(), "{answer}");
        }
    }
}

fn answer(part: Part, event: &[u8]) -> Option<Value> {
    let event: Value = serde_json::from_slice(event).ok()?;
    if event.get("hook_event_name").and_then(Value::as_str) != Some("SessionStart")
        || event.get("source").and_then(Value::as_str) != Some("compact")
    {
        return None;
    }
    let path = Path::new(event.get("transcript_path")?.as_str()?);
    // A pipe or a device under that name would hold the hook up.
    if !path.is_absolute() || !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let session = Session::read(BufReader::new(File::open(path).ok()?));
    let note = match part {
        Part::Messages => session.messages_note(),
        Part::Job => session.job_note(),
    }?;
    Some(json!({"hookSpecificOutput": {
        "hookEventName": "SessionStart",
        "additionalContext": note,
    }}))
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::{answer, Part};

    fn asked(source: &str, path: &std::path::Path, part: Part) -> Option<Value> {
        let event = json!({"hook_event_name": "SessionStart", "source": source,
            "transcript_path": path.to_string_lossy()});
        answer(part, event.to_string().as_bytes())
    }

    #[test]
    fn only_a_summary_gets_the_messages_back() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("session.jsonl");
        let row = json!({"type": "user", "message": {"content": "Use tabs."}});
        std::fs::write(&path, format!("{row}\n")).unwrap();
        let note = asked("compact", &path, Part::Messages).unwrap();
        let text = note["hookSpecificOutput"]["additionalContext"].as_str();
        assert!(text.unwrap().ends_with("- Use tabs."));
        assert_eq!(asked("compact", &path, Part::Job), None);
        for source in ["startup", "resume", "clear"] {
            assert_eq!(asked(source, &path, Part::Messages), None);
        }
    }

    #[test]
    fn what_cannot_be_read_gives_nothing() {
        let folder = tempfile::tempdir().unwrap();
        assert_eq!(asked("compact", folder.path(), Part::Messages), None);
        let missing = folder.path().join("missing.jsonl");
        assert_eq!(asked("compact", &missing, Part::Messages), None);
        assert_eq!(answer(Part::Messages, b"not json"), None);
    }
}
