//! A here-string of a kept value, read as the pipe it stands for.
//!
//! `grep -q ok <<< "$out"` hands `grep` the text `echo "$out" | grep -q ok`
//! hands it. The shell runs the same program with the same words either way.
//! Guard read only the second, so a script that kept a command's output and
//! then searched it was refused with no approval to give, unless its author
//! happened to write the pipe.
//!
//! The restatement decides nothing. The result is judged in full, so the
//! value that feeds the program and the program itself keep every rule they
//! have.

use crate::pretool::simple_commands::{simple_commands, Simple};
use guard_contracts::PreToolResultV1;
use serde_json::Value;

/// Programs that read standard input as data and run none of it. A shell or
/// an interpreter runs what it reads, and `read` sets a name in this shell
/// that it would lose in a pipeline, so none of them is here.
const READERS: &[&str] = &[
    "awk", "cat", "column", "cut", "diff", "egrep", "fgrep", "fmt", "fold", "grep", "head", "jq",
    "nl", "rev", "rg", "sed", "sort", "tail", "tr", "uniq", "wc",
];

const MAX_RESTATED: usize = 8;

/// Replace a verdict that only says the text could not be evaluated with the
/// verdict for its restatement. A sandbox verdict stands only when the
/// launcher, which rebuilds its shape from the raw text, would run it.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: super::super::PathContext<'_>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    if raw.reason_code != "native_command_extension_evaluation_failed" {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let Some(piped) = here_strings_piped(&command) else {
        return raw;
    };
    let judged = judge(&super::payload_with_command(payload, &command, &piped));
    if judged.minimum_action == "sandbox-required"
        && !super::chain_literals::launch::launches_as_judged(&judged, &command, context)
    {
        return super::chain_literals::launch::reviewed(judged);
    }
    judged
}

/// `text` with each here-string that feeds a value to one of [`READERS`]
/// written as a pipe from `echo`; `None` when there is none.
pub(crate) fn here_strings_piped(text: &str) -> Option<String> {
    if !text.contains("<<<") {
        return None;
    }
    let mut restated: Option<String> = None;
    for _ in 0..MAX_RESTATED {
        let current = restated.as_deref().unwrap_or(text);
        let commands = simple_commands(current)?;
        let Some(next) = commands.iter().find_map(|simple| pipe_one(current, simple)) else {
            break;
        };
        restated = Some(next);
    }
    restated
}

fn pipe_one(text: &str, simple: &Simple) -> Option<String> {
    let [(operator, value)] = simple.here_strings.as_slice() else {
        return None;
    };
    let program = simple.words.first()?;
    if simple.other_input
        || program.start > *operator
        || !READERS.contains(&&text[program.start..program.end])
    {
        return None;
    }
    let written = &text[value.start..value.end];
    // `${name:=text}` sets the name in this shell, which a pipe would not.
    if !written.contains('$') || written.contains("${") && written.contains('=') {
        return None;
    }
    let whole = written.len() > 1 && written.starts_with('"') && written.ends_with('"');
    let bare = !written.contains(['"', '\'', '\\']);
    let value_text = match (whole, bare) {
        // Text such as `"$a"'x'"$b"` starts and ends with a quote too.
        (true, _) if one_quoted_span(written) => written.to_owned(),
        // A here-string word is never split, so quotes change nothing.
        (_, true) => format!("\"{written}\""),
        _ => return None,
    };
    Some(format!(
        "{}echo {value_text} | {}{}",
        &text[..program.start],
        text[program.start..*operator].trim_end_matches([' ', '\t']),
        &text[value.end..],
    ))
}

/// Whether the quote that opens `written` is closed only by its last
/// character, not counting quotes inside a substitution.
fn one_quoted_span(written: &str) -> bool {
    let inner = &written[1..written.len() - 1];
    // Quotes inside `$( … )` are its own; anything else must hold none.
    let Some(commands) = simple_commands(&format!("echo {written}")) else {
        return false;
    };
    let Some(word) = commands.last().and_then(|simple| simple.words.last()) else {
        return false;
    };
    let mut outside = String::new();
    // `echo ` and the opening quote come before `inner`.
    let mut at = 0;
    for &(start, end) in &word.substitutions {
        let (start, end) = (start.saturating_sub(6), end.saturating_sub(6));
        outside.push_str(inner.get(at..start).unwrap_or("\""));
        at = end;
    }
    outside.push_str(inner.get(at..).unwrap_or("\""));
    !outside.contains('"')
}

#[cfg(test)]
#[path = "restated_input_tests.rs"]
mod tests;
