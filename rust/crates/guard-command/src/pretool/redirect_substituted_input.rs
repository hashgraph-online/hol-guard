//! Plain `< path` input redirects inside a command substitution.
//!
//! The input projection places a redirect only on a command of the outer
//! list, so `n=$(wc -l < out.log)` or `echo "lines: $(wc -l < out.log)"` left
//! the redirect in the text, where the parser models nothing, and the command
//! blocked with no approval left to give it. Inside a substitution whose body
//! is one simple command, the redirect feeds that command and nothing else,
//! which is what `cat path | cmd` does, and `$(< path)` is the shell's own
//! spelling of `$(cat path)`. The body is rewritten that way and the whole
//! rewritten text is judged: the read keeps the proof `cat` gets, and the
//! command it feeds stays an operand-free filter judged as a command of its
//! own, so `$(bash < script.sh)` still reads as a shell fed a script.
//!
//! A body is rewritten only when it is one command with exactly one plain
//! `<` after its words and a literal path for a target. A separator, a pipe,
//! a nested substitution, a variable, a backtick, an escape, another
//! redirect, `<<`, `<&`, `<>` or `<(`, or quoting this scan cannot follow
//! leaves the whole text as sent, which keeps the fail-closed path.

use guard_contracts::PreToolResultV1;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
}

/// The parser models nothing in a substitution that still holds its `<`, so
/// the raw text can only report that the controls could not evaluate it. The
/// rewritten text runs the same programs on the same file, and every control
/// evaluates it, so its verdict answers for the command: a read of a
/// credential file still asks and a script fed to a shell still blocks.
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
    let Some(rewritten) = rewrite(&command) else {
        return raw;
    };
    let judged = judge(&super::payload_with_command(payload, &command, &rewritten));
    settle_projected(raw, judged, |judged| {
        super::chain_literals::launch::launches_as_judged(judged, &command, context)
    })
}

fn settle_projected(
    raw: PreToolResultV1,
    judged: PreToolResultV1,
    launches_as_judged: impl FnOnce(&PreToolResultV1) -> bool,
) -> PreToolResultV1 {
    // The launcher rebuilds its shape from the raw text. Preserve the
    // original refusal if the required containment cannot run that shape.
    if judged.minimum_action == "sandbox-required" && !launches_as_judged(&judged) {
        return raw;
    }
    judged
}

/// The text with each substitution body that reads one file through `<`
/// spelled as `cat path | cmd`, or `None` when no body was rewritten or a
/// substitution could not be read.
pub(super) fn rewrite(raw: &str) -> Option<String> {
    if raw.contains("<<") || raw.contains('`') {
        return None;
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len() + 16);
    let mut quote = Quote::None;
    let mut rewrote = false;
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        match quote {
            Quote::Single => {
                if current == '\'' {
                    quote = Quote::None;
                }
                out.push(current);
                index += 1;
                continue;
            }
            Quote::Double if current == '"' => quote = Quote::None,
            Quote::None if current == '\'' => quote = Quote::Single,
            Quote::None if current == '"' => quote = Quote::Double,
            _ => {}
        }
        if current == '\\' {
            out.push(current);
            if let Some(next) = chars.get(index + 1) {
                out.push(*next);
            }
            index += 2;
            continue;
        }
        if current == '$' && chars.get(index + 1) == Some(&'(') {
            if chars.get(index + 2) == Some(&'(') {
                return None;
            }
            let (body, end) = body(&chars, index + 2)?;
            match read_body(&body) {
                Some(spelled) => {
                    out.push_str("$(");
                    out.push_str(&spelled);
                    out.push(')');
                    rewrote = true;
                }
                None if body.contains('<') => return None,
                None => {
                    out.push_str("$(");
                    out.push_str(&body);
                    out.push(')');
                }
            }
            index = end + 1;
            continue;
        }
        out.push(current);
        index += 1;
    }
    (rewrote && quote == Quote::None).then_some(out)
}

/// The body that starts at `start` and the index of the `)` closing it. A
/// body may hold single-quoted text and double-quoted text without `$`, but
/// no `(`, `$`, backslash or newline of its own, so the first unquoted `)`
/// is the one that closes it.
fn body(chars: &[char], start: usize) -> Option<(String, usize)> {
    let mut quote = Quote::None;
    let mut index = start;
    while let Some(&current) = chars.get(index) {
        match quote {
            Quote::Single if current == '\'' => quote = Quote::None,
            Quote::Single if current == '\n' => return None,
            Quote::Single => {}
            Quote::Double if current == '"' => quote = Quote::None,
            Quote::Double if matches!(current, '$' | '\\' | '\n') => return None,
            Quote::Double => {}
            Quote::None => match current {
                ')' => return Some((chars[start..index].iter().collect(), index)),
                '\'' => quote = Quote::Single,
                '"' => quote = Quote::Double,
                '(' | '$' | '\\' | '\n' => return None,
                _ => {}
            },
        }
        index += 1;
    }
    None
}

/// `cmd args < path` as `cat path | cmd args`, and `< path` as `cat path`.
fn read_body(body: &str) -> Option<String> {
    let at = unquoted_redirect(body)?;
    let (before, after) = (&body[..at], &body[at + 1..]);
    if after.starts_with(['<', '&', '>', '(']) {
        return None;
    }
    let target = after.trim();
    if !literal_target(target) {
        return None;
    }
    // `wc -l 0< log` names standard input by number; any other word glued
    // to the operator is a descriptor or text this scan does not read.
    let before = match before.strip_suffix('0') {
        Some(rest) if rest.is_empty() || rest.ends_with([' ', '\t']) => rest,
        _ if before.is_empty() || before.ends_with([' ', '\t']) => before,
        _ => return None,
    };
    let command = before.trim();
    if command.is_empty() {
        return Some(format!("cat {target}"));
    }
    if command.starts_with('!') || command.contains([';', '&', '|', '>', '{', '}', '#', '\t']) {
        return None;
    }
    Some(format!("cat {target} | {command}"))
}

/// The byte offset of the only unquoted `<` in `body`.
fn unquoted_redirect(body: &str) -> Option<usize> {
    let mut quote = Quote::None;
    let mut found = None;
    for (offset, value) in body.char_indices() {
        match quote {
            Quote::Single if value == '\'' => quote = Quote::None,
            Quote::Double if value == '"' => quote = Quote::None,
            Quote::None if value == '\'' => quote = Quote::Single,
            Quote::None if value == '"' => quote = Quote::Double,
            Quote::None if value == '<' => {
                if found.is_some() {
                    return None;
                }
                found = Some(offset);
            }
            _ => {}
        }
    }
    if quote != Quote::None {
        return None;
    }
    found
}

/// A path the shell opens exactly as written, for this reader and the outer
/// input redirect alike: a plain word, or a plain word wholly inside one
/// pair of quotes, `"out.log"` or `'out.log'`. The quotes are kept when the
/// word is read back, so a quoted `~` stays a literal name. A word the shell
/// would expand, split or read as an option is not one.
pub(super) fn literal_target(target: &str) -> bool {
    let word = ['"', '\'']
        .into_iter()
        .find_map(|quote| {
            target
                .strip_prefix(quote)
                .and_then(|rest| rest.strip_suffix(quote))
        })
        .unwrap_or(target);
    !word.is_empty()
        && word.len() <= 4096
        && !word.starts_with('-')
        && word
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || "._-/+@%,=:~".contains(value))
}

#[cfg(test)]
#[path = "redirect_substituted_input_tests.rs"]
mod tests;
