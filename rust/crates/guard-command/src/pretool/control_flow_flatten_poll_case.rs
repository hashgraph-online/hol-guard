//! A `case` that ends a poll:
//! `case "$s" in completed*) echo "CI $s"; break;; *) echo waiting;; esac`.
//!
//! Each pass picks one arm. An arm that ends in `break` runs on the pass that
//! leaves, so it runs at most once and its steps are taken the way the step
//! after an `if` test is. Every other arm runs on passes that stay, so, like
//! the rest of the body, it may only print or sleep. The word and the patterns
//! choose an arm and run nothing, so as in a plain `case` they stay out of the
//! flat list; the word may only read a name the pass bound.

use super::super::{arm_list, closing, keyword, plain_pattern, starts_a_command, subject};

/// Stands in for the lifted `case` in the body text. `flatten` refuses control
/// characters, so no command the agent wrote can spell it.
pub(in super::super) const MARKER: &str = "\u{2}";

/// The `case` a poll body ends on.
pub(in super::super) struct CaseExit {
    pub(in super::super) word: String,
    pub(in super::super) arms: Vec<Arm>,
}

pub(in super::super) struct Arm {
    /// Whether the arm's pattern is `*`, which takes every word.
    pub(in super::super) catch_all: bool,
    pub(in super::super) items: Vec<(String, &'static str)>,
}

/// `body` with its first `case` in command position replaced by [`MARKER`],
/// and that `case` read, or `None` when the body holds no `case` this reading
/// follows. Without one the body is read as it stands, and a `;;` there keeps
/// its review.
pub(in super::super) fn lift(body: &str) -> Option<(String, CaseExit)> {
    let start = case_start(body)?;
    let (word, mut rest) = subject(keyword(&body[start..], "case")?)?;
    if starts_a_command(word) {
        return None;
    }
    let mut arms = Vec::new();
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\n']);
        if let Some(after) = closing(rest) {
            if arms.is_empty() {
                return None;
            }
            let end = body.len() - after.len();
            let text = format!("{}{MARKER}{}", &body[..start], &body[end..]);
            let word = word.to_owned();
            return Some((text, CaseExit { word, arms }));
        }
        let (pattern, after) = rest.split_once(')')?;
        if !plain_pattern(pattern) {
            return None;
        }
        let catch_all = pattern.trim().trim_start_matches('(').trim() == "*";
        let (items, after) = arm_list(after)?;
        arms.push(Arm { catch_all, items });
        rest = after;
    }
}

/// Where the first `case` keyword in command position starts: at the start of
/// the body or after a `;` or newline, outside quotes and parentheses.
fn case_start(body: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut boundary = true;
    for (index, character) in body.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some('\'') => {
                if character == '\'' {
                    quote = None;
                }
                continue;
            }
            Some(_) => {
                match character {
                    '\\' => escaped = true,
                    '"' => quote = None,
                    _ => {}
                }
                continue;
            }
            None => {}
        }
        match character {
            ' ' | '\t' => {}
            ';' | '\n' => boundary = depth == 0,
            '(' => {
                depth += 1;
                boundary = false;
            }
            ')' => {
                depth = depth.checked_sub(1)?;
                boundary = false;
            }
            _ => {
                // The loop's own `done` closes the body. A `case` after it
                // belongs to the list that follows the loop, not to a pass.
                if boundary && closes_loop(&body[index..]) {
                    return None;
                }
                if boundary && keyword(&body[index..], "case").is_some() {
                    return Some(index);
                }
                match character {
                    '\\' => escaped = true,
                    '\'' | '"' => quote = Some(character),
                    _ => {}
                }
                boundary = false;
            }
        }
    }
    None
}

/// Whether `text` starts with the `done` that closes the loop.
fn closes_loop(text: &str) -> bool {
    text.strip_prefix("done").is_some_and(|rest| {
        rest.chars().next().is_none_or(|next| {
            matches!(next, ' ' | '\t' | '\n' | ';' | '|' | '&' | ')' | '<' | '>')
        })
    })
}
