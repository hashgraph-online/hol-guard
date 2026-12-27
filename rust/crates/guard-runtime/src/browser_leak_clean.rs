//! SBP D5: whether a session has read nothing of the person's yet.
//!
//! The first ordinary step on a new site needs no card while there is nothing private an agent could
//! take there. Guard has to know the whole session for that, so only a session it saw start counts.
//! After a restart of Guard, a resume or an unknown start every step asks as before.
//!
//! Ordinary workspace files and command output do not end the clean state. Their text is in the
//! session's index, so it cannot leave in an address, a field or a form (`browser_leak_check.rs`).

use std::collections::HashSet;
use std::path::Path;

use guard_command::secret_path_probe::is_secret_path;
use serde_json::{json, Map, Value};

use super::{hook, with_session};

/// Servers the relay stands in front of, per session.
const MAX_SERVERS: usize = 16;
/// The longest command whose words are looked at. A longer one ends the clean state.
const MAX_COMMAND: usize = 16 * 1024;
const PATH_KEYS: [&str; 6] = [
    "file_path",
    "filePath",
    "path",
    "target_file",
    "notebook_path",
    "filename",
];
const COMMAND_KEYS: [&str; 2] = ["command", "cmd"];

#[derive(Default)]
enum State {
    #[default]
    Open,
    /// Guard typed a saved password on this site. The browser is signed in there and nowhere else.
    OnlySite(String),
    Ended,
}

#[derive(Default)]
pub(crate) struct CleanState {
    started: bool,
    state: State,
    relayed: HashSet<String>,
}

impl CleanState {
    /// Guard saw the session begin. What ended before stays ended.
    pub(super) fn start(&mut self) {
        self.started = true;
    }

    pub(super) fn started(&self) -> bool {
        self.started
    }

    pub(super) fn end(&mut self) {
        self.state = State::Ended;
    }

    pub(super) fn signed_in(&mut self, site: &str) {
        self.state = match &self.state {
            State::Open => State::OnlySite(site.to_owned()),
            State::OnlySite(only) if only == site => return,
            _ => State::Ended,
        };
    }

    pub(super) fn holds_on(&self, site: &str) -> bool {
        match &self.state {
            State::Open => true,
            State::OnlySite(only) => only == site,
            State::Ended => false,
        }
    }

    /// The relay reports what `server` answers, so the hook leaves its browser to the relay.
    pub(super) fn relayed(&mut self, server: &str) {
        if self.relayed.len() < MAX_SERVERS {
            self.relayed.insert(server.to_lowercase());
        }
    }

    pub(super) fn is_relayed(&self, server: Option<&str>) -> bool {
        server.is_some_and(|server| self.relayed.contains(server))
    }
}

/// Remembers a session its agent has just started.
pub(crate) fn started(harness: &str, session_id: &str) {
    note_start(harness, &json!({ "session_id": session_id }));
}

/// Whether Guard saw the session of `payload` begin.
#[cfg(test)]
pub(crate) fn has_started(harness: &str, payload: &Value) -> bool {
    let key = hook::session_key(harness, payload).unwrap();
    with_session(&key, |session| session.clean.started())
}

/// Remembers that a conversation went on after a resume, a compaction or a clear.
pub(crate) fn went_on(harness: &str, session_id: &str) {
    note_end(harness, &json!({ "session_id": session_id }));
}

/// Reads a lifecycle event. Only a new session counts: a resumed, compacted or cleared one may hold
/// what the agent read before, so it ends the clean state. Cursor names no source, and fires the
/// event for new ones only.
pub(crate) fn on_lifecycle_event(harness: &str, event: &str, payload: &Map<String, Value>) {
    let event = event.replace(['_', '-'], "").to_ascii_lowercase();
    let source = payload.get("source");
    let new = match source.and_then(Value::as_str) {
        Some(source) => source == "startup",
        None => source.is_none() && harness == "cursor",
    };
    match event.as_str() {
        "sessionstart" if new => note_start(harness, &Value::Object(payload.clone())),
        "sessionstart" | "postcompaction" => note_end(harness, &Value::Object(payload.clone())),
        _ => {}
    }
}

fn note_end(harness: &str, payload: &Value) {
    if let Some(key) = hook::session_key(harness, payload) {
        with_session(&key, |session| session.clean.end());
    }
}

fn note_start(harness: &str, payload: &Value) {
    if let Some(key) = hook::session_key(harness, payload) {
        with_session(&key, |session| {
            session.clean.start();
            session.leaks.note_start();
        });
    }
}

/// Whether a file or command tool was pointed at a file that holds secrets.
pub(super) fn reads_a_secret(payload: &Value) -> bool {
    let input = ["tool_input", "toolInput"]
        .iter()
        .find_map(|key| payload.get(*key))
        .unwrap_or(payload);
    let cwd = payload.get("cwd").and_then(Value::as_str).map(Path::new);
    let home = std::env::home_dir();
    let secret = |path: &str| !path.is_empty() && is_secret_path(path, cwd, home.as_deref());
    let texts = |keys: &'static [&'static str]| {
        keys.iter()
            .filter_map(|key| input.get(*key)?.as_str())
            .collect::<Vec<_>>()
    };
    texts(&PATH_KEYS).into_iter().any(secret)
        || texts(&COMMAND_KEYS).into_iter().any(|command| {
            command.len() > MAX_COMMAND
                || shell_words(command).is_none_or(|words| words.iter().any(|word| secret(word)))
                || command
                    .split(|letter: char| {
                        letter.is_whitespace() || "\"'`;|&<>()=,{}".contains(letter)
                    })
                    .any(secret)
        })
}

/// The words of `command` as the shell passes them on, with quotes joined and escapes read. None when
/// a word depends on the files it matches, or is spelled in codes, so Guard cannot name the file.
fn shell_words(command: &str) -> Option<Vec<String>> {
    let mut words = vec![String::new()];
    let mut letters = command.chars().peekable();
    let mut quote = None;
    while let Some(letter) = letters.next() {
        let next = letters.peek().copied();
        match (quote, letter) {
            (Some(open), _) if letter == open => quote = None,
            (Some('\''), _) => words.last_mut()?.push(letter),
            (None, '$') if next == Some('\'') => return None,
            (None, '\'' | '"') => quote = Some(letter),
            (_, '\\') => match letters.next() {
                None | Some('\n') => {}
                Some(escaped) => words.last_mut()?.push(escaped),
            },
            (None, '*' | '?' | '[') => return None,
            (None, '{') if next.is_some_and(|next| next != '}' && !next.is_whitespace()) => {
                return None;
            }
            (None, _) if letter.is_whitespace() || "`;|&<>()=,{}".contains(letter) => {
                words.push(String::new());
            }
            _ => words.last_mut()?.push(letter),
        }
    }
    // An open quote goes on in text Guard does not have.
    quote.is_none().then_some(words)
}

/// Ends the clean state of `session`, as reading something of the person's does.
#[cfg(test)]
pub(crate) fn end_of(session: &mut super::Session) {
    session.clean.end();
}

#[cfg(test)]
#[path = "browser_leak_clean_tests.rs"]
mod tests;
