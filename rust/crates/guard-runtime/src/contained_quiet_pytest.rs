//! Quieter pytest output for a call Guard runs in its contained sink.
//!
//! A passing pytest run prints a header, one line per test under `-v`, and
//! progress dots, none of which an agent needs to read: in measured agent
//! sessions that noise was more than half of every pytest result. A contained
//! call already runs from a snapshot Guard writes, so the snapshot carries the
//! command with `-q --no-header` placed right after the pytest command word.
//! Failures, errors and the summary line still print.
//!
//! The flags go before the user's own arguments, so an explicit `-v` still
//! counts against the added `-q`. A run that already asks for quiet output
//! (`-q`, `--quiet`, `--no-header`) keeps its own flags. Only
//! output changes: the sink reruns native authority on the snapshot, so the
//! quieter command is judged on its own and gains nothing the original lacked.
//! Each simple command is judged on its own: a pytest word counts only
//! where a command starts, and only that command's arguments say whether it
//! is already quiet. A command with a backslash, a heredoc, a substitution or
//! a pytest word inside quotes keeps its own bytes.

use serde_json::{Map, Value};

const QUIET_FLAGS: &str = " -q --no-header";

/// The tool input with its command made quiet, or `None` when the command
/// runs no pytest this can quiet.
pub(crate) fn quiet_pytest(input: &Map<String, Value>) -> Option<Map<String, Value>> {
    let command = input.get("command")?.as_str()?;
    let quiet = quiet_command(command)?;
    let mut input = input.clone();
    input.insert("command".to_owned(), Value::String(quiet));
    Some(input)
}

/// `command` with the quiet flags after each pytest command word, judged one
/// simple command at a time: a pytest word counts only where its own simple
/// command starts (after `uv run`, `python -m` or `timeout N`), and only that
/// command's own arguments decide whether it is already quiet. A command with
/// a backslash, a heredoc or a substitution keeps its bytes, as does one with
/// unbalanced quotes.
fn quiet_command(command: &str) -> Option<String> {
    if ["\\", "<<", "`", "$("]
        .iter()
        .any(|mark| command.contains(mark))
    {
        return None;
    }
    let mut out = String::with_capacity(command.len() + QUIET_FLAGS.len());
    let mut last = 0;
    for segment in segments(command)? {
        let words = words(command, segment);
        let raw: Vec<&str> = words
            .iter()
            .map(|&(start, end)| &command[start..end])
            .collect();
        let Some(at) = pytest_word(&raw) else {
            continue;
        };
        if raw[at + 1..]
            .iter()
            .any(|word| already_quiet(&word.replace(['\'', '"'], "")))
        {
            continue;
        }
        let end = words[at].1;
        out.push_str(&command[last..end]);
        out.push_str(QUIET_FLAGS);
        last = end;
    }
    (last > 0).then(|| {
        out.push_str(&command[last..]);
        out
    })
}

/// The index of the pytest command word in one simple command's words, past
/// any `uv run`, `python -m` and `timeout N` launchers. The word must be
/// written without quotes (`.venv/bin/pytest`, `py.test`).
fn pytest_word(words: &[&str]) -> Option<usize> {
    let mut at = 0;
    loop {
        let word = words.get(at)?;
        let next = words.get(at + 1).copied();
        let launcher = match *word {
            "uv" => next == Some("run"),
            "python" | "python3" => next == Some("-m"),
            "timeout" => {
                next.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            }
            _ => false,
        };
        if !launcher {
            break;
        }
        at += 2;
    }
    let word = words.get(at)?;
    let name = word.rsplit('/').next().unwrap_or(word);
    let plain = word
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._/-".contains(&byte));
    (plain && (name == "pytest" || name == "py.test")).then_some(at)
}

/// A word that already asks pytest for less output: `--no-header`,
/// `--quiet`, or a short flag cluster with `q` in it (`-q`, `-xq`, `-qq`).
/// Such a run keeps its own flags: one more `-q` makes it `-qq`, where pytest
/// drops the "N failed, M passed" line an agent reads the result from.
fn already_quiet(word: &str) -> bool {
    word == "--no-header"
        || word == "--quiet"
        || word.strip_prefix('-').is_some_and(|flags| {
            !flags.starts_with('-')
                && flags.contains('q')
                && flags.bytes().all(|byte| byte.is_ascii_alphabetic())
        })
}

/// The byte ranges of the simple commands in `command`, split at unquoted
/// `;`, `&`, `|`, `(`, `)` and newlines. The `&` of a redirection (`2>&1`,
/// `<&0`, `&>log`) stays inside its command. `None` for unbalanced quotes.
fn segments(command: &str) -> Option<Vec<(usize, usize)>> {
    let bytes = command.as_bytes();
    let mut found = Vec::new();
    let mut quote = None;
    let mut start = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        let redirection = byte == b'&'
            && (index
                .checked_sub(1)
                .is_some_and(|before| b"<>".contains(&bytes[before]))
                || bytes.get(index + 1) == Some(&b'>'));
        match quote {
            Some(mark) if byte == mark => quote = None,
            Some(_) => {}
            None if redirection => {}
            None if byte == b'\'' || byte == b'"' => quote = Some(byte),
            None if b";&|()\n".contains(&byte) => {
                found.push((start, index));
                start = index + 1;
            }
            None => {}
        }
    }
    found.push((start, command.len()));
    quote.is_none().then_some(found)
}

/// The byte ranges of the words in one simple command, split at unquoted
/// whitespace.
fn words(command: &str, (start, end): (usize, usize)) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut quote = None;
    let mut word = None;
    for (index, byte) in command.bytes().enumerate().take(end).skip(start) {
        match quote {
            Some(mark) if byte == mark => quote = None,
            Some(_) => {}
            None if byte.is_ascii_whitespace() => {
                if let Some(begin) = word.take() {
                    found.push((begin, index));
                }
                continue;
            }
            None if byte == b'\'' || byte == b'"' => quote = Some(byte),
            None => {}
        }
        word.get_or_insert(index);
    }
    if let Some(begin) = word {
        found.push((begin, end));
    }
    found
}

#[cfg(test)]
#[path = "contained_quiet_pytest_tests.rs"]
mod tests;
