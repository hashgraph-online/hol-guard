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
//! A command with a heredoc or a pytest word inside quotes keeps its own
//! bytes.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

const QUIET_FLAGS: &str = " -q --no-header";

/// A pytest command word where a simple command starts, after `uv run`,
/// `python -m` or `timeout N`, optionally spelled with a directory
/// (`.venv/bin/pytest`). The word must end at whitespace or the end of the
/// command.
static PYTEST_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|[;&|(]\s*|\buv\s+run\s+|\bpython3?\s+-m\s+|\btimeout\s+\d+\s+)(?:[\w./-]*/)?(?:py\.test|pytest)(?:\s|$)",
    )
    .expect("pytest word pattern")
});

/// The tool input with its command made quiet, or `None` when the command
/// runs no pytest this can quiet.
pub(crate) fn quiet_pytest(input: &Map<String, Value>) -> Option<Map<String, Value>> {
    let command = input.get("command")?.as_str()?;
    let quiet = quiet_command(command)?;
    let mut input = input.clone();
    input.insert("command".to_owned(), Value::String(quiet));
    Some(input)
}

fn quiet_command(command: &str) -> Option<String> {
    if command.contains("<<") || command.split_whitespace().any(already_quiet) {
        return None;
    }
    let quoted = quoted_bytes(command)?;
    let mut out = String::with_capacity(command.len() + QUIET_FLAGS.len());
    let mut last = 0;
    for found in PYTEST_WORD.find_iter(command) {
        let text = found.as_str();
        let word_end = found.start() + text.trim_end().len();
        if quoted[word_end - 1] {
            continue;
        }
        out.push_str(&command[last..word_end]);
        out.push_str(QUIET_FLAGS);
        last = word_end;
    }
    (last > 0).then(|| {
        out.push_str(&command[last..]);
        out
    })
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

/// For each byte of `command`, whether it sits inside single or double
/// quotes. `None` for unbalanced quotes, which this leaves alone.
fn quoted_bytes(command: &str) -> Option<Vec<bool>> {
    let bytes = command.as_bytes();
    let mut quoted = vec![false; bytes.len()];
    let mut quote = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match quote {
            Some(mark) if byte == mark => {
                quoted[index] = true;
                quote = None;
            }
            Some(b'"') if byte == b'\\' => {
                quoted[index] = true;
                if index + 1 < bytes.len() {
                    quoted[index + 1] = true;
                }
                index += 1;
            }
            Some(_) => quoted[index] = true,
            None if byte == b'\'' || byte == b'"' => {
                quoted[index] = true;
                quote = Some(byte);
            }
            None if byte == b'\\' => index += 1,
            None => {}
        }
        index += 1;
    }
    quote.is_none().then_some(quoted)
}

#[cfg(test)]
#[path = "contained_quiet_pytest_tests.rs"]
mod tests;
