//! A count read inside arithmetic: `echo $(( $(nproc) / 2 ))` or
//! `pp=$(( $(ps -o ppid= -p 4242) ))`.
//!
//! Arithmetic evaluates the text a substitution prints, and a subscript in
//! that text, `a[$(cmd)]`, runs the command it names. A substitution that can
//! print nothing but digits and blanks (see [`counted::prints_count`]) leaves
//! the arithmetic a number, the way `$((n + 1))` is one, so the shell runs
//! the inner command and computes a number. The inner command is judged as
//! a command of its own by the caller, and the value is written as a number.
//!
//! The slot is refused when the arithmetic holds anything but operators,
//! names, numbers and whole substitutions (see
//! [`crate::shell_structure::arithmetic::wrapping_close`]), when the body
//! expands anything, and when anything earlier in the chain could change what
//! the inner command reads, as [`compared`](super::compared) refuses it.
//!
//! [`counted::prints_count`]: super::compared::counted::prints_count

use super::{commented, dollar_quoted, steered, MAX_BODY_CHARS};
use crate::shell_structure::ShellCommandSubstitution;

/// The number a count is written as. `1` is the line-number stand-in, whose
/// slot check refuses everything but a `sed` range.
pub(super) const COUNT_VALUE: &str = "12";

/// The number `substitution` is written as when it is a count read inside a
/// `$(( … ))`.
///
/// `chars` is the heredoc-masked command, which keeps every index.
pub(in super::super) fn stand_in(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> Option<&'static str> {
    counted_slot(chars, spans, substitution).then_some(COUNT_VALUE)
}

fn counted_slot(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    let body = &substitution.body;
    if substitution.kind != "dollar"
        || body.len() > MAX_BODY_CHARS
        || body.contains(['$', '`', '\\', '\n'])
        // The body is trimmed; a newline the shell reads ends a command.
        || chars[substitution.start..substitution.end].contains(&'\n')
        || !super::compared::counted::prints_count(body)
        || dollar_quoted(chars, spans)
        || commented(chars, spans)
    {
        return false;
    }
    let Some((open, close)) = (0..substitution.start).rev().find_map(|open| {
        crate::shell_structure::arithmetic::wrapping_close(chars, open)
            .filter(|&close| substitution.end <= close)
            .map(|close| (open, close))
    }) else {
        return false;
    };
    let from = assigned_from(chars, open, close);
    let received = if from == open {
        printed(chars, spans, open)
    } else {
        uses_printed(chars, spans, from, close)
    };
    received && !steered(chars, spans, from)
}

/// Whether every later use of the name assigned at `from` is an argument of
/// `echo` or `printf`, outside any substitution. The stand-in is
/// written into each place the name expands, so a use by any other program,
/// `n=$(( $(nproc) )); cat "$n"`, would be judged with a number the shell
/// does not compute. A use inside arithmetic names the variable without a
/// `$`, so every word that spells the name counts as a use.
fn uses_printed(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    from: usize,
    close: usize,
) -> bool {
    let word = |at: usize| {
        chars
            .get(at)
            .is_some_and(|c| *c == '_' || c.is_ascii_alphanumeric())
    };
    let length = (from..chars.len()).take_while(|&at| word(at)).count();
    let name = &chars[from..from + length];
    (close + 1..chars.len().saturating_sub(length - 1)).all(|at| {
        chars[at..at + length] != *name
            || at.checked_sub(1).is_some_and(word)
            || word(at + length)
            || (!spans.iter().any(|span| span.start <= at && at < span.end)
                && printed(chars, spans, at))
    })
}

/// Programs that only print the number they are given. `sleep` is not one:
/// the stand-in would pass its duration bound while the shell waits for the
/// real count, however large.
const RECEIVERS: [&str; 2] = ["echo", "printf"];

/// Whether the word at `open` is an argument of `echo` or `printf`. Any
/// other program, an extension's among them, could judge the number itself,
/// and the stand-in is not the number the shell computes.
/// The braces of a plain parameter expansion, `echo ${n}`, delimit the name
/// and are not a group or a brace expansion. Any other `${…}` can hold an
/// operator and a word, `${x:-; echo }`, so it refuses.
fn printed(chars: &[char], spans: &[ShellCommandSubstitution], open: usize) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let (mut begins, mut closes) = (0, None);
    for (at, &character) in chars.iter().enumerate().take(open) {
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '{' if !single && at.checked_sub(1).is_some_and(|before| chars[before] == '$') => {
                let Some(close) = plain_expansion_close(chars, at) else {
                    return false;
                };
                closes = Some(close);
            }
            '}' if !single && closes == Some(at) => closes = None,
            '{' | '}' | '<' | '>' if !single && !double => return false,
            ';' | '&' | '|' | '\n' | '(' | ')' if !single && !double => begins = at + 1,
            _ => {}
        }
    }
    let segment: String = chars[begins..open].iter().collect();
    let mut words = segment.split_ascii_whitespace();
    let program = words.find(|word| !matches!(*word, "do" | "then" | "else" | "!"));
    !single && program.is_some_and(|program| RECEIVERS.contains(&program))
}

/// Where the `}` of `${name}` opened at `brace` sits, when only a name is
/// between the braces.
fn plain_expansion_close(chars: &[char], brace: usize) -> Option<usize> {
    let length = chars[brace + 1..]
        .iter()
        .take_while(|c| **c == '_' || c.is_ascii_alphanumeric())
        .count();
    let close = brace + 1 + length;
    (length > 0 && chars.get(close) == Some(&'}')).then_some(close)
}

/// Where the word that assigns the arithmetic at `open` starts, as `PP=` in
/// `PP=$(( $(nproc) ))`, or `open` when no assignment owns it. The shell
/// expands the value before it assigns the name, so the name cannot change
/// what the inner command reads, and the scan before it still judges every
/// earlier word. Only an assignment that is a whole command counts: one that
/// prefixes a program, `X=$(( … )) gh pr merge 17`, hands that program a
/// value the text does not hold, so the scan still sees the assignment.
fn assigned_from(chars: &[char], open: usize, close: usize) -> usize {
    use crate::shell_structure::arithmetic::{assignment_start, ends_command};
    assignment_start(chars, open)
        .filter(|_| ends_command(chars, open, close))
        .unwrap_or(open)
}
