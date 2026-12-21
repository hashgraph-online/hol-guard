//! `ps -o command= -p $PPID` is how agents ask which program started their
//! shell, and `ps -p $$ -o comm=` which shell they are in. `$$` is the
//! shell's own process id and `$PPID` its parent's. Neither can be assigned:
//! bash and zsh both refuse, so each always expands to one process id.
//!
//! As a word of its own right after the `-p` of `ps` (see
//! [`crate::read_only_fanout::process::selects_by_id`]), every value either
//! can take selects one process, which the id stand-in does too, so the use is
//! written as that stand-in and the `ps` is judged on its words. A use
//! anywhere else, in single quotes, after an escape, glued to other text or
//! subscripted as zsh's `$PPID[1]`, is left as written and stays opaque.
//! A command with a here-document is left whole, since its body is not
//! shell words, and so is one with arithmetic expansion, whose operands Bash
//! evaluates as expressions rather than reading them as words.

use super::git_value::command_before;
use crate::read_only_fanout::process::{selects_by_id, PROCESS_ID};

const MAX_COMMAND_CHARS: usize = 4096;

/// The command with each process-id use in a `ps -p` slot written as the
/// stand-in; `None` when there is none.
pub(crate) fn project(command: &str) -> Option<String> {
    if command.len() > MAX_COMMAND_CHARS || !command.contains('$') {
        return None;
    }
    // Shell line continuation is removed before heredoc or arithmetic syntax
    // is recognized. Never project operands in either of those forms.
    let joined = command.replace("\\\n", "");
    if joined.contains("<<") || joined.contains("$((") || joined.contains("$[") {
        return None;
    }
    let original: Vec<char> = command.chars().collect();
    let masked = crate::shell_comment_lines::mask_comments(command);
    let chars: Vec<char> = masked.chars().collect();
    if chars.len() != original.len() {
        return None;
    }
    let (mut single, mut escaped) = (false, false);
    let mut out = String::with_capacity(command.len());
    let mut replaced = false;
    let mut at = 0;
    while at < chars.len() {
        let character = chars[at];
        if escaped {
            escaped = false;
        } else if character == '\\' && !single {
            escaped = true;
        } else if character == '\'' && !in_double(&chars, at) {
            single = !single;
        } else if character == '$' && !single {
            if let Some(width) = use_width(&chars[at..]) {
                if in_slot(&chars, at, width) {
                    out.push_str(PROCESS_ID);
                    replaced = true;
                    at += width;
                    continue;
                }
            }
        }
        // Scan masked text, but retain the original comment and every other byte.
        out.push(original[at]);
        at += 1;
    }
    replaced.then_some(out)
}

/// The length of a `$$`, `$PPID` or `${PPID}` at the start of `rest`.
fn use_width(rest: &[char]) -> Option<usize> {
    let starts = |text: &str| {
        rest.len() >= text.len() && rest.iter().zip(text.chars()).all(|(a, b)| *a == b)
    };
    if starts("${PPID}") {
        return Some(7);
    }
    if starts("$PPID") {
        return Some(5);
    }
    starts("$$").then_some(2)
}

/// Whether the `"` state at `at` is open, counted outside single quotes and
/// escapes.
fn in_double(chars: &[char], at: usize) -> bool {
    open_quotes(chars, at).1
}

/// Whether a `'` and a `"` are open at `at`, counted outside escapes.
fn open_quotes(chars: &[char], at: usize) -> (bool, bool) {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for &character in &chars[..at] {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            _ => {}
        }
    }
    (single, double)
}

/// Whether the use at `start`, `width` long, is a whole word right after the
/// `-p` of a `ps`, bare or alone in double quotes.
fn in_slot(chars: &[char], start: usize, width: usize) -> bool {
    let Some(before) = command_before(chars, &[], start) else {
        return false;
    };
    let quoted = before.ends_with('"');
    // The word starts outside every quote: before its own `"` when quoted,
    // so `"x -p $PPID "` is one larger argument, not a whole word.
    let opening = start - usize::from(quoted);
    if open_quotes(chars, opening) != (false, false) {
        return false;
    }
    let end = start + width;
    if quoted && chars.get(end) != Some(&'"') {
        return false;
    }
    let after = chars.get(end + usize::from(quoted));
    let head = before.strip_suffix('"').unwrap_or(&before);
    let words: Vec<&str> = head.split_ascii_whitespace().collect();
    head.ends_with([' ', '\t'])
        && after.is_none_or(|c| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&' | ')'))
        && matches!(words.as_slice(), ["ps", .., option] if selects_by_id(option))
}

#[cfg(test)]
#[path = "chain_literals_shell_pid_tests.rs"]
mod tests;
