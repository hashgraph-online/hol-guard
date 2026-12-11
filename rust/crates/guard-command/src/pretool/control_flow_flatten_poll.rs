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
//! (`true` or `:` for `while`, `false` for `until`), the body holds plain
//! bindings, at most one exit and nothing but `sleep`, `echo` and `printf`
//! besides, and no item opens a file. The exit is an `if`, a `TEST && break`,
//! or a `case` on a bound name whose leaving arm ends in `break`. An expansion may only read a name an
//! earlier binding of the same pass filled, so the flat list reads the value
//! the loop read. Every other shape keeps its review.

use super::super::for_loop_unroll::body::{body_items, body_items_keeping_substitutions};
use super::super::for_loop_unroll::{ordinary_loop_name, valid_identifier};
use super::loops::{asks_the_same_question_each_pass, only_waits, opens_no_file, trailing_list};
use super::{assemble, collect};
use std::borrow::Cow;

#[path = "control_flow_flatten_poll_case.rs"]
mod case;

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
    if !forever || *separator != "; " {
        return None;
    }
    poll_body(after_test, None)
}

/// A numeric header can bound a status poll without copying its body
/// once per attempt. Only the existing numeric grammars may supply it.
pub(super) fn counted_poll(rest: &str) -> Option<String> {
    use super::super::for_loop_unroll::{seq::seq_words, sequence};
    const MAX_ATTEMPTS: usize = 120;
    let (name, rest) = rest.split_once([' ', '\t'])?;
    if !valid_identifier(name) || !ordinary_loop_name(name) {
        return None;
    }
    let range = super::keyword(rest.trim_start_matches([' ', '\t']), "in")?;
    let braces = range.starts_with('{');
    let (numbers, consumed) = if braces {
        sequence(range, MAX_ATTEMPTS)?
    } else {
        seq_words(range, MAX_ATTEMPTS)?
    };
    if numbers.is_empty() || numbers.len() > MAX_ATTEMPTS {
        return None;
    }
    let rest = range[consumed..].trim_start_matches([' ', '\t']);
    let rest = rest
        .strip_prefix([';', '\n'])?
        .trim_start_matches([' ', '\t', '\n']);
    let body = super::keyword(rest, "do")?;
    poll_body(body, Some((name, numbers.len(), braces)))
}

fn poll_body(after_test: &str, counted: Option<(&str, usize, bool)>) -> Option<String> {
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
                if step == "break" {
                    break;
                }
                if !plain_step(&step, &bound) {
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
            if exit != "break" || after != "; " || !asks(&text, &bound) {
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
            if exits > 0 {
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
    // loop: one spins, the other never stops on its own terms.
    if exits != 1 || waits == 0 {
        return None;
    }
    let after = trailing_list(tail)?;
    if let Some((counter, attempts, braces)) = counted {
        // A failed seq can leave the loop unentered. Do not turn a read
        // of an inherited value after done into a read of the captured one.
        if bound.len() != 1
            || bound[0] == counter
            || after
                .iter()
                .any(|(text, _)| !prints(text, &bound) || (!braces && text.contains('$')))
        {
            return None;
        }
        counted_steps(&parts, &bound, attempts)?;
    }
    if !after.is_empty() {
        collect(&mut parts, after, "")?;
    }
    assemble(&parts, "")
}

/// Only a status read may repeat. Every captured command still goes
/// through the ordinary producer and extension checks. Count every wait,
/// even waits on mutually exclusive paths, against the command budget.
fn counted_steps(
    parts: &[(String, &'static str)],
    bound: &[String],
    attempts: usize,
) -> Option<()> {
    use super::super::safe_scalar::{sleep_seconds, MAX_SAFE_SLEEP_SECONDS};
    let (first, steps) = parts.split_first()?;
    let (_, value) = first.0.split_once('=')?;
    let inner = value
        .strip_prefix('"')
        .unwrap_or(value)
        .strip_prefix("$(")?;
    if !["gh run view ", "gh pr view ", "gh pr checks ", "date +"]
        .iter()
        .any(|prefix| inner.starts_with(prefix))
    {
        return None;
    }
    let mut seconds = 0.0;
    for (step, _) in steps {
        if only_waits(step) {
            let duration = step.split_whitespace().nth(1)?;
            seconds += sleep_seconds(&[duration.to_owned()])?;
        } else if !(prints(step, bound)
            || step.starts_with("[ ") && step.ends_with(" ]") && reads_only(step, bound, false))
        {
            return None;
        }
    }
    (seconds > 0.0 && seconds * attempts as f64 <= MAX_SAFE_SLEEP_SECONDS).then_some(())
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
            Some(((last, _), steps)) if last == "break" => (steps, true),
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
fn asks(test: &str, bound: &[String]) -> bool {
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
fn plain_step(step: &str, bound: &[String]) -> bool {
    !step.is_empty() && !starts_with_control(step) && reads_only(step, bound, true)
}

/// Whether any stage of `step` binds a name or changes the shell's state.
fn changes_state(step: &str) -> bool {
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
    let quoted = value
        .strip_prefix("\"$(")
        .and_then(|rest| rest.strip_suffix(")\""))
        .or_else(|| {
            value
                .strip_prefix("$(")
                .and_then(|rest| rest.strip_suffix(')'))
        });
    let plain = match quoted {
        Some(inner) => expands_nothing(inner),
        None => {
            !value.is_empty()
                && value.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '+' | '/')
                })
        }
    };
    plain.then(|| name.to_owned())
}

/// Whether a substitution's text holds only plain words and quoted words that
/// expand nothing: no expansion, no list, no redirection and no escape, inside
/// or outside the quotes.
fn expands_nothing(inner: &str) -> bool {
    let mut quote: Option<char> = None;
    for character in inner.chars() {
        match (quote, character) {
            (_, '`' | '(' | ')' | '\\') => return false,
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), _) => {}
            (Some(_), '$') => return false,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(character),
            (None, '$' | ';' | '|' | '&' | '<' | '>') => return false,
            (None, _) => {}
        }
    }
    quote.is_none()
}

fn starts_with_control(text: &str) -> bool {
    text.split_whitespace()
        .next()
        .is_some_and(|word| CONTROL.contains(&word) || word.starts_with(['(', '{']))
}

/// Whether every `$` in `text` reads a name in `bound`, spelled `$name` or
/// `${name}`, and no backtick appears. `substitutions` also lets a whole
/// `$(...)` through, which the ordinary proofs read in the flat list.
fn reads_only(text: &str, bound: &[String], substitutions: bool) -> bool {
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
