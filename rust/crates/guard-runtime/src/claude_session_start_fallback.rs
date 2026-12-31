//! The hand-off of the SessionStart hook to the installer's Python command.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use super::LateEvent;
use crate::claude_compact_note::Session;
use crate::claude_compact_note_hook as compact_note;

/// How long a late event may still take to arrive once the answer is ready.
pub(super) const ARRIVAL: Duration = Duration::from_millis(100);

/// The Python SessionStart command, inheriting argv order, environment,
/// stdin, stdout and stderr.
pub(super) fn fallback_process(argv: &[String]) -> Command {
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]);
    command
}

/// Hand off to the Python SessionStart command with the event this lane read
/// on its stdin, the late reader's bytes once a slow caller closes stdin, or,
/// with neither, this process's stdin. What `notes` finds for the event is
/// added to its answer.
pub(super) fn hand_off(
    argv: &[String],
    event: &[u8],
    late: Option<LateEvent>,
    notes: &dyn Fn(&[u8]) -> Option<Session>,
) -> i32 {
    if event.is_empty() && late.is_none() {
        return replace(argv);
    }
    let mut command = fallback_process(argv);
    command.stdin(Stdio::piped());
    let early = notes(event);
    // Whether a late event asks for notes shows only once it is here.
    if early.is_some() || late.is_some() {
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
    let (arrived, late_event) = mpsc::channel();
    if let Some(mut stdin) = child.stdin.take() {
        let event = event.to_vec();
        std::thread::spawn(move || {
            if let Ok(Ok(event)) = late.map_or(Ok(Ok(event)), |late| late.recv()) {
                let _ = stdin.write_all(&event);
                drop(stdin);
                let _ = arrived.send(event);
            }
        });
    }
    let mut delivered = true;
    if let Some(mut stdout) = child.stdout.take() {
        let mut own = Vec::new();
        let _ = stdout.read_to_end(&mut own);
        let session = early.or_else(|| notes(&late_event.recv_timeout(ARRIVAL).ok()?));
        let answer = with_notes(own, session.as_ref());
        delivered = deliver(&mut io::stdout().lock(), &answer);
    }
    let status = child.wait().ok().and_then(|status| status.code());
    match status.unwrap_or(1) {
        0 if !delivered => 1,
        code => code,
    }
}

/// Whether all of `answer` reached the caller.
fn deliver(output: &mut impl Write, answer: &[u8]) -> bool {
    output
        .write_all(answer)
        .and_then(|()| output.flush())
        .is_ok()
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

/// The Python command's answer with the notes on `session`; anything that is not text
/// passes through unchanged.
fn with_notes(own: Vec<u8>, session: Option<&Session>) -> Vec<u8> {
    match String::from_utf8(own) {
        Ok(own) => compact_note::added(own, session).into_bytes(),
        Err(odd) => odd.into_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::{deliver, with_notes, Session};

    const ANSWER: &str = r#"{"hookSpecificOutput":{"hookEventName":"SessionStart","additionalContext":"Guard is on."}}"#;

    fn session() -> Session {
        let row = r#"{"type":"user","message":{"content":"Tidy up the parser."}}"#;
        Session::read(row.as_bytes())
    }

    #[test]
    fn lean_notes_follow_the_python_answer() {
        let answer = with_notes(ANSWER.into(), Some(&session()));
        let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
        let context = answer["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(context.starts_with("Guard is on.\n\n"), "{context}");
        assert!(context.ends_with("\n- Tidy up the parser."), "{context}");
    }

    #[test]
    fn lean_answers_that_do_not_arrive_are_a_failure() {
        assert!(deliver(&mut Vec::new(), b"answer"));
        assert!(!deliver(&mut [0u8; 3].as_mut_slice(), b"answer"));
    }

    #[test]
    fn lean_notes_leave_other_answers_alone() {
        assert_eq!(with_notes(ANSWER.into(), None), ANSWER.as_bytes());
        for other in [&b""[..], b"not json", b"\xff\xfe"] {
            assert_eq!(with_notes(other.to_vec(), Some(&session())), other);
        }
    }
}
