//! The hand-off of the SessionStart hook to the installer's Python command.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};

use super::LateEvent;
use crate::claude_compact_note_hook as compact_note;

/// The Python SessionStart command, inheriting argv order, environment,
/// stdin, stdout and stderr.
pub(super) fn fallback_process(argv: &[String]) -> Command {
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]);
    command
}

/// Hand off to the Python SessionStart command with the event this lane read
/// on its stdin, the late reader's bytes once a slow caller closes stdin, or,
/// with neither, this process's stdin. `notes` are added to its answer.
pub(super) fn hand_off(
    argv: &[String],
    event: &[u8],
    late: Option<LateEvent>,
    notes: Option<&str>,
) -> i32 {
    if event.is_empty() && late.is_none() {
        return replace(argv);
    }
    let mut command = fallback_process(argv);
    command.stdin(Stdio::piped());
    if notes.is_some() {
        command.stdout(Stdio::piped());
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = writeln!(
                io::stderr(),
                "claude session start fallback could not start: {error}"
            );
            return 1;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let event = event.to_vec();
        std::thread::spawn(move || {
            if let Ok(Ok(event)) = late.map_or(Ok(Ok(event)), |late| late.recv()) {
                let _ = stdin.write_all(&event);
            }
        });
    }
    if let Some(mut stdout) = child.stdout.take() {
        let mut own = Vec::new();
        let _ = stdout.read_to_end(&mut own);
        let answer = with_notes(own, notes);
        let _ = io::stdout().lock().write_all(&answer);
    }
    child
        .wait()
        .ok()
        .and_then(|status| status.code())
        .unwrap_or(1)
}

/// Replace this process with the Python SessionStart command.
#[cfg(unix)]
fn replace(argv: &[String]) -> i32 {
    use std::os::unix::process::CommandExt;

    let error = fallback_process(argv).exec();
    let _ = writeln!(
        io::stderr(),
        "claude session start fallback could not start: {error}"
    );
    1
}

/// Windows has no `exec`: run the Python SessionStart command with this
/// process's stdin, stdout and stderr, and exit with its status.
#[cfg(not(unix))]
fn replace(argv: &[String]) -> i32 {
    match fallback_process(argv).status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(error) => {
            let _ = writeln!(
                io::stderr(),
                "claude session start fallback could not start: {error}"
            );
            1
        }
    }
}

/// The Python command's answer with `notes` added; anything that is not text
/// passes through unchanged.
fn with_notes(own: Vec<u8>, notes: Option<&str>) -> Vec<u8> {
    match String::from_utf8(own) {
        Ok(own) => compact_note::added(own, notes).into_bytes(),
        Err(odd) => odd.into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::with_notes;

    const ANSWER: &str = r#"{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"Guard is on."}}"#;

    #[test]
    fn lean_notes_follow_the_python_answer() {
        let answer = with_notes(ANSWER.into(), Some("Current job: tidy up."));
        let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
        assert_eq!(
            answer["hookSpecificOutput"]["additionalContext"],
            "Guard is on.\n\nCurrent job: tidy up."
        );
    }

    #[test]
    fn lean_notes_leave_other_answers_alone() {
        assert_eq!(with_notes(ANSWER.into(), None), ANSWER.as_bytes());
        for other in [&b""[..], b"not json", b"\xff\xfe"] {
            assert_eq!(with_notes(other.to_vec(), Some("note")), other);
        }
    }
}
