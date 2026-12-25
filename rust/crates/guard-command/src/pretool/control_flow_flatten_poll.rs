//! `while true; do ...; if TEST; then STEP; break; fi; sleep N; done`, a poll.
//!
//! An agent that waits for a moment or a state and then acts once writes this
//! loop: every pass reads a value, asks one question about it, and sleeps; the
//! pass whose answer is yes takes its step and leaves. The loop never ends on
//! its own, but it reaches nothing one pass does not. Each pass binds the same
//! names to fresh values, asks the same question and prints or sleeps, so no
//! pass leaves anything behind for the next to build on, and the step after
//! `then` runs at most once, on the pass that ends the loop. A flat
//! `BINDINGS; TEST; STEP; sleep N` therefore holds everything the loop can do,
//! and each command in it still faces the ordinary proofs.
//!
//! The reading is narrow on purpose. The loop's own test is a constant
//! (`true` or `:` for `while`, `false` for `until`) or one question that
//! reads no name, which the flat list then holds first, the body holds plain
//! bindings, at most one exit and nothing but `sleep`, `echo` and `printf`
//! besides, and no item opens a file. The exit is an `if`, a `TEST && break`,
//! or a `case` on a bound name whose leaving arm ends in `break`. `exit` or
//! `exit N` leaves the same way: it also skips the commands after the loop,
//! which the flat list still holds, so the list is never less than what
//! runs. An expansion may only read a name an earlier binding of the same
//! pass filled, so the flat list reads the value the loop read. Every other shape keeps its review.

use super::super::for_loop_unroll::body::{body_items, body_items_keeping_substitutions};
use super::super::for_loop_unroll::{ordinary_loop_name, valid_identifier};
use super::loops::{asks_the_same_question_each_pass, only_waits, opens_no_file, trailing_list};
use super::{assemble, collect};
use std::borrow::Cow;

#[path = "control_flow_flatten_poll_case.rs"]
pub(super) mod case;

/// Words that start a construct or leave one. A step or a body item spelled
/// with one is a shape this reading does not follow.
const CONTROL: &[&str] = &[
    "if", "then", "elif", "else", "fi", "while", "until", "for", "do", "done", "case", "esac",
    "break", "continue", "exit", "return", "{", "}", "(", ")",
];

/// The flat list of a poll, or `None` when `rest` (the text after `while` or
/// `until`) is any other loop.
pub(super) fn flatten_poll(rest: &str, until: bool) -> Option<String> {
    let (test, _, after_test) = body_items(rest, "", &["do"])?;
    let [(condition, separator)] = test.as_slice() else {
        return None;
    };
    let forever = if until {
        condition == "false"
    } else {
        matches!(condition.as_str(), "true" | ":")
    };
    if *separator != "; " {
        return None;
    }
    if forever {
        return poll_body(after_test, true, None, true);
    }
    // `while [ $(date +%s) -lt 1900000000 ]; do ...`: the loop asks a question
    // of its own before each pass, and stops when the answer changes. The
    // question reads no name, so no pass changes what it asks. It may be
    // answered before the first pass, so the commands after the loop may not
    // read a name the body binds. A pass pauses, as an endless poll's does.
    if !asks(condition, &[]) {
        return None;
    }
    let body = poll_body(after_test, false, None, false)?;
    Some(format!("{}; {body}", condition.trim()))
}

/// `for NAME in WORD...; do BODY; done`, a poll that gives up after a
/// counted number of passes. Its body is read as a poll's is. A pass that
/// reads the loop name reads a name no binding filled, which the reading
/// refuses, so every pass is the same pass. The count only shortens the
/// loop, so neither the exit nor the pause is required: a counted loop that
/// never leaves early still stops, and one that never pauses only asks its
/// question as many times as the words allow.
pub(super) fn flatten_counted_poll(command: &str) -> Option<String> {
    let (name, after_do, enters) = super::super::for_loop_unroll::counted::counted_body(command)?;
    poll_body(after_do, false, Some(name), enters)
}

/// The flat list of a poll body, the text after `do`. `forever` says the
/// loop never ends on its own, so it needs exactly one exit.
/// `loop_name` is a counted loop's variable, which the body may not bind;
/// every other loop needs a pause.
/// `enters` says the loop takes at least one pass.
fn poll_body(
    after_test: &str,
    forever: bool,
    loop_name: Option<&str>,
    enters: bool,
) -> Option<String> {
    // The item reader trims Unicode whitespace, which the shell keeps as
    // part of a word, so `exit` followed by one could be a different
    // command. Such a body is not read as a poll.
    if after_test
        .chars()
        .any(|c| c.is_whitespace() && !c.is_ascii())
    {
        return None;
    }
    let (body_text, mut case_exit) = match case::lift(after_test) {
        Some((text, exit)) => (Cow::Owned(text), Some(exit)),
        None => (Cow::Borrowed(after_test), None),
    };
    let (body, _, tail) = body_items_keeping_substitutions(&body_text, &["done"])?;
    let mut bound: Vec<String> = Vec::new();
    let mut parts: Vec<(String, &'static str)> = Vec::new();
    let (mut exits, mut waits) = (0usize, 0usize);
    let mut items = body.into_iter().peekable();
    while let Some((text, separator)) = items.next() {
        if let Some(test) = text.strip_prefix("if ") {
            // `if TEST; then [STEP;]... break; fi`
            if separator != "; " || !asks(test, &bound) {
                return None;
            }
            parts.push((test.trim().to_owned(), "; "));
            let (first, separator) = items.next()?;
            let mut step = first.strip_prefix("then ")?.trim().to_owned();
            let mut separator = separator;
            loop {
                if separator != "; " {
                    return None;
                }
                if leaves_poll(&step) {
                    break;
                }
                // A counted loop may run out of passes before this step
                // runs, so a step that binds a name or changes the directory
                // would hand the tail a value the shell never set.
                if !plain_step(&step, &bound) || (!forever && changes_state(&step)) {
                    return None;
                }
                parts.push((step, "; "));
                (step, separator) = items.next()?;
            }
            let (closing, separator) = items.next()?;
            if closing != "fi" || separator != "; " {
                return None;
            }
            exits += 1;
        } else if text == case::MARKER {
            if separator != "; " {
                return None;
            }
            waits += usize::from(case_exit_parts(case_exit.take()?, &bound, &mut parts)?);
            exits += 1;
        } else if separator == " && " {
            // `TEST && break`
            let (exit, after) = items.next()?;
            if !leaves_poll(&exit) || after != "; " || !asks(&text, &bound) {
                return None;
            }
            parts.push((text, "; "));
            exits += 1;
        } else if separator != "; " {
            return None;
        } else if let Some(name) = binding(&text) {
            // A binding after the exit runs only on passes that stay in the
            // loop, so the flat list would read a later value than the
            // pass that leaves.
            // A counted loop's own name keeps the unroller's rule: a body
            // that rebinds it is not read as the same pass.
            if exits > 0 || loop_name == Some(name.as_str()) {
                return None;
            }
            parts.push((text, "; "));
            bound.push(name);
        } else if only_waits(&text) {
            parts.push((text, "; "));
            waits += 1;
        } else if prints(&text, &bound) {
            parts.push((text, "; "));
        } else {
            return None;
        }
    }
    // A poll with no way out, or with no pause between asks, is some other
    // loop: one spins, the other never stops on its own terms. A pause on the
    // way out of the loop is not one between asks, so `waits` leaves it out.
    // Only a counted loop, which stops by itself, may go without.
    if exits > 1 || (forever && exits != 1) || (loop_name.is_none() && waits == 0) {
        return None;
    }
    let after = trailing_list(tail)?;
    // A counted loop may take no pass at all: a glob that matches nothing
    // leaves its names as they were. Unless its header names at least one
    // pass, the commands after it may not read a name the body binds.
    if !enters
        && bound
            .iter()
            .any(|name| after.iter().any(|(item, _)| reads_name(item, name)))
    {
        return None;
    }
    if !after.is_empty() {
        collect(&mut parts, after, "")?;
    }
    assemble(&parts, "")
}

/// Whether `word` leaves the poll: `break`, or `exit` with no status or a
/// plain decimal one after spaces or tabs. Any other status is an expansion
/// or text the shell would read for itself.
pub(super) fn leaves_poll(word: &str) -> bool {
    match word.strip_prefix("exit") {
        Some("") => true,
        Some(status) => {
            let code = status.trim_start_matches([' ', '\t']);
            code.len() < status.len()
                && (1..=3).contains(&code.len())
                && code.bytes().all(|b| b.is_ascii_digit())
        }
        None => word == "break",
    }
}

/// Add the arms of a `case` exit to the flat list, and say whether every pass
/// that stays sleeps in its arm. `None` when the `case` is not one a pass
/// stands for.
fn case_exit_parts(
    exit: case::CaseExit,
    bound: &[String],
    parts: &mut Vec<(String, &'static str)>,
) -> Option<bool> {
    if !reads_only(&exit.word, bound, false) {
        return None;
    }
    let mut leaves = false;
    let mut staying_arms_wait = exit.arms.iter().any(|arm| arm.catch_all);
    for arm in exit.arms {
        let (steps, leaving) = match arm.items.split_last() {
            Some(((last, _), steps)) if leaves_poll(last) => (steps, true),
            _ => (arm.items.as_slice(), false),
        };
        let mut waited = false;
        for (step, separator) in steps {
            if *separator != "; " {
                return None;
            }
            if leaving {
                // Only one arm runs, but the flat list holds every arm, so a
                // leaving arm that binds a name or changes the directory
                // would hand a later command the value of an arm that never
                // ran.
                if !plain_step(step, bound) || changes_state(step) {
                    return None;
                }
            } else if only_waits(step) {
                waited = true;
            } else if !prints(step, bound) {
                return None;
            }
            parts.push((step.clone(), "; "));
        }
        leaves |= leaving;
        staying_arms_wait &= leaving || waited;
    }
    leaves.then_some(staying_arms_wait)
}

/// The question a pass asks: one command that opens no file, changes no shell
/// state and reads only names this pass bound.
pub(super) fn asks(test: &str, bound: &[String]) -> bool {
    let test = test.trim();
    !test.is_empty()
        && !starts_with_control(test)
        && reads_only(test, bound, true)
        && opens_no_file(test)
        && asks_the_same_question_each_pass(&[(test.to_owned(), "; ")])
        && test
            .split('|')
            .all(|stage| !super::command_word_changes_shell_state(stage.trim()))
}

/// The step the exiting pass takes. It runs once, so it is any plain command
/// the ordinary proofs read, as long as it reads only names this pass bound.
pub(super) fn plain_step(step: &str, bound: &[String]) -> bool {
    !step.is_empty() && !starts_with_control(step) && reads_only(step, bound, true)
}

/// Whether `text` expands `name`, as `$name` or `${name...}`.
pub(super) fn reads_name(text: &str, name: &str) -> bool {
    text.match_indices('$').any(|(at, _)| {
        let rest = &text[at + 1..];
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        rest.strip_prefix(name).is_some_and(|after| {
            !after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
    })
}

/// Whether any stage of `step` binds a name or changes the shell's state.
pub(super) fn changes_state(step: &str) -> bool {
    step.split('|')
        .any(|stage| super::command_word_changes_shell_state(stage.trim()))
}

/// `echo` or `printf` with no redirection, which prints a progress line each
/// pass and leaves nothing behind.
fn prints(text: &str, bound: &[String]) -> bool {
    matches!(text.split_whitespace().next(), Some("echo" | "printf"))
        && reads_only(text, bound, false)
        && opens_no_file(text)
}

/// `NAME=VALUE`, where the name is an ordinary lowercase loop name and the
/// value is a literal word or one whole command substitution. The name it
/// returns is the one later items may read.
fn binding(text: &str) -> Option<String> {
    let (name, value) = text.split_once('=')?;
    if !valid_identifier(name) || !ordinary_loop_name(name) {
        return None;
    }
    bound_value(value).then(|| name.to_owned())
}

/// Whether `value` is a literal word or one whole command substitution.
pub(super) fn bound_value(value: &str) -> bool {
    let quoted = value
        .strip_prefix("\"$(")
        .and_then(|rest| rest.strip_suffix(")\""))
        .or_else(|| {
            value
                .strip_prefix("$(")
                .and_then(|rest| rest.strip_suffix(')'))
        });
    match quoted {
        Some(inner) => expands_nothing(&without_error_handling(inner)),
        None => {
            !value.is_empty()
                && value.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '+' | '/')
                })
        }
    }
}

/// A capture's command without the `2>/dev/null` or `2>&1` a poll writes
/// into it, wherever one ends a word. A failed lookup then leaves an empty
/// value or its own error text, but the value still comes from the same
/// commands, and the flat list keeps the whole capture for the ordinary
/// proofs.
fn without_error_handling(inner: &str) -> String {
    let text = inner.trim_end();
    let mut kept = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((at, sink)) = [" 2>/dev/null", " 2>&1"]
        .into_iter()
        .filter_map(|sink| {
            rest.match_indices(sink)
                .find(|(at, _)| {
                    rest[at + sink.len()..]
                        .chars()
                        .next()
                        .is_none_or(|c| matches!(c, ' ' | '|'))
                })
                .map(|(at, _)| (at, sink))
        })
        .min()
    {
        kept.push_str(&rest[..at]);
        rest = &rest[at + sink.len()..];
    }
    kept.push_str(rest);
    kept
}

/// Whether a substitution's text holds only plain words and quoted words that
/// expand nothing: no expansion, no list, no redirection and no escape, inside
/// double quotes or outside any quote. Single-quoted text is read as written,
/// so `awk -F'\t' '$2=="x"'` expands nothing. A single `|` joins stages of
/// one pipeline, which the flat list still holds whole, so each stage faces
/// the ordinary proofs there; `||` and every other list keep the refusal.
fn expands_nothing(inner: &str) -> bool {
    let chars: Vec<char> = inner.chars().collect();
    let mut quote: Option<char> = None;
    for (index, &character) in chars.iter().enumerate() {
        match (quote, character) {
            (Some('\''), '\'') => quote = None,
            (Some('\''), _) => {}
            (_, '`' | '(' | ')' | '\\') => return false,
            (Some('"'), '"') => quote = None,
            (Some(_), '$') => return false,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '|') if lone_pipe(&chars, index) => {}
            (None, '$' | ';' | '|' | '&' | '<' | '>') => return false,
            (None, _) => {}
        }
    }
    quote.is_none()
}

/// Whether the `|` at `index` is a pipe, not half of `||` or the `|&` that
/// also sends the error stream on.
fn lone_pipe(chars: &[char], index: usize) -> bool {
    index > 0 && chars[index - 1] != '|' && !matches!(chars.get(index + 1), Some('|' | '&'))
}

pub(super) fn starts_with_control(text: &str) -> bool {
    text.split_whitespace()
        .next()
        .is_some_and(|word| CONTROL.contains(&word) || word.starts_with(['(', '{']))
}

/// Whether every `$` in `text` reads a name in `bound`, spelled `$name` or
/// `${name}`, and no backtick appears. `substitutions` also lets a whole
/// `$(...)` through, which the ordinary proofs read in the flat list.
pub(super) fn reads_only(text: &str, bound: &[String], substitutions: bool) -> bool {
    if text.contains('`') {
        return false;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '$' {
            index += 1;
            continue;
        }
        let rest = &chars[index + 1..];
        let (name, width) = match rest.first() {
            Some('(') if substitutions => {
                index += 2;
                continue;
            }
            Some('{') => {
                let Some(close) = rest.iter().position(|c| *c == '}') else {
                    return false;
                };
                (rest[1..close].iter().collect::<String>(), close + 1)
            }
            _ => {
                let length = rest
                    .iter()
                    .take_while(|c| c.is_ascii_alphanumeric() || **c == '_')
                    .count();
                (rest[..length].iter().collect::<String>(), length)
            }
        };
        if name.is_empty() || !bound.contains(&name) {
            return false;
        }
        index += 1 + width;
    }
    true
}

#[cfg(test)]
#[path = "control_flow_flatten_poll_tests.rs"]
mod tests;
