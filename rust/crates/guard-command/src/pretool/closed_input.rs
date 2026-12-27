//! A closed standard input, `<&-`, read as the null device.
//!
//! `ssh web-1 uptime <&-` and `ssh web-1 uptime </dev/null` both leave the
//! program nothing to read and name no file, but only the second had a model.
//! The first failed evaluation and blocked with no approval left to give it,
//! even for a user who had allowed the login. Here
//! the text is judged with each closure written as the null device, so rules,
//! permissions, pipes and lists read both the same way. The sandbox launcher
//! repeats the projection, so a contained verdict launches what was judged.
//!
//! Closing standard output or error is left alone: the next file the program
//! opens takes that descriptor, so its output can land there.

use guard_contracts::PreToolResultV1;
use serde_json::Value;

const MAX_COMMAND_BYTES: usize = 32_768;

/// `text` with each redirect that closes standard input (`<&-`, `0<&-` or
/// `0>&-`) written as `</dev/null`, or `None` when it has none or holds
/// quoting this scan does not read: a heredoc, a comment, `$'...'`, an
/// expansion with quoting rules of its own, or an open quote.
///
/// Line continuations are removed first, as the shell does before it splits
/// words, so one inside a word or a redirect changes nothing.
pub(in crate::pretool) fn as_null_device(text: &str) -> Option<String> {
    let joined = without_line_continuations(text);
    let text = joined.as_str();
    if text.len() > MAX_COMMAND_BYTES
        || !text.contains("&-")
        || ["<<", "#", "$'", "$\"", "${", "$[", "((", "[[", "`", "\0"]
            .iter()
            .any(|unread| text.contains(unread))
    {
        return None;
    }
    let bytes = text.as_bytes();
    let mut read = String::with_capacity(text.len() + 16);
    let (mut quote, mut copied, mut index) = (None, 0, 0);
    // Where the last escaped character ends. An escaped space joins words.
    let mut escaped = 0;
    while index < bytes.len() {
        let current = bytes[index];
        match (quote, current) {
            (Some(open), _) if current == open => quote = None,
            (Some(b'"') | None, b'\\') => {
                index += 1;
                escaped = index + 1;
            }
            // A quote inside a double-quoted `$(...)` opens a word of its own.
            (Some(b'"'), b'$') if bytes.get(index + 1) == Some(&b'(') => return None,
            (None, b'\'' | b'"') => quote = Some(current),
            (None, b'<' | b'>') if bytes[index + 1..].starts_with(b"&-") => {
                let kept = text[..index].trim_end_matches('0');
                let named = kept.len() < index;
                // `web0<&-` closes input too, but `web0` is an argument, and
                // so is the `a0` that `$(echo a)0` passes.
                let whole = kept.is_empty()
                    || kept.len() != escaped
                        && kept.ends_with([' ', '\t', '\n', ';', '&', '|', '(']);
                let closes = if named {
                    whole
                } else {
                    // `3<&-` closes another descriptor and `<><&-` is no closure.
                    current == b'<'
                        && !kept.ends_with(|last: char| {
                            last.is_ascii_digit() || matches!(last, '<' | '>' | '}')
                        })
                };
                // `<&-x` hands the shell another word.
                let ends = bytes.get(index + 3).is_none_or(|next| {
                    matches!(next, b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b')')
                });
                if closes && ends {
                    read.push_str(&text[copied..kept.len()]);
                    if !kept.is_empty() && !kept.ends_with([' ', '\t', '\n']) {
                        read.push(' ');
                    }
                    read.push_str("</dev/null");
                    index += 3;
                    copied = index;
                    continue;
                }
            }
            _ => {}
        }
        index += 1;
    }
    if copied == 0 || quote.is_some() {
        return None;
    }
    read.push_str(&text[copied..]);
    Some(read)
}

/// `text` without the backslash-newline pairs the shell removes. Single quotes
/// keep theirs.
pub(super) fn without_line_continuations(text: &str) -> String {
    let mut joined = String::with_capacity(text.len());
    let mut quote = None;
    let mut characters = text.chars().peekable();
    while let Some(current) = characters.next() {
        match (quote, current) {
            (Some(open), _) if current == open => quote = None,
            (Some('"') | None, '\\') => {
                if characters.next_if_eq(&'\n').is_none() {
                    joined.push(current);
                    joined.extend(characters.next());
                }
                continue;
            }
            (None, '\'' | '"') => quote = Some(current),
            _ => {}
        }
        joined.push(current);
    }
    joined
}

/// Replace a review of the raw text, or a block that only says the raw text
/// could not be evaluated, with the verdict for the same command reading the
/// null device. A sandbox verdict stands only when the launcher, which
/// rebuilds its shape from the raw text, would run it.
pub(super) fn rejudge(
    raw: PreToolResultV1,
    payload: &Value,
    context: super::super::PathContext<'_>,
    judge: impl Fn(&Value) -> PreToolResultV1,
) -> PreToolResultV1 {
    let unevaluated = raw.reason_code == "native_command_extension_evaluation_failed";
    if raw.minimum_action != "review" && !unevaluated {
        return raw;
    }
    let Some(command) = super::extract_generic_signals(payload)
        .ok()
        .and_then(|signals| signals.command)
    else {
        return raw;
    };
    let Some(projected) = as_null_device(&command) else {
        return raw;
    };
    let judged = judge(&super::payload_with_command(payload, &command, &projected));
    match judged.minimum_action.as_str() {
        "allow" | "warn" | "review" | "block" => judged,
        "sandbox-required"
            if super::chain_literals::launch::launches_as_judged(&judged, &command, context) =>
        {
            judged
        }
        _ => raw,
    }
}

#[cfg(test)]
#[path = "closed_input_tests.rs"]
pub(in crate::pretool) mod tests;
