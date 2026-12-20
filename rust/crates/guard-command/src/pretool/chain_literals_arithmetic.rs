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
const COUNT_VALUE: &str = "12";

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
    (from != open || printed(chars, spans, open)) && !steered(chars, spans, from)
}

/// Programs that only print or wait on the number they are given.
const RECEIVERS: [&str; 3] = ["echo", "printf", "sleep"];

/// Whether the arithmetic at `open` is an argument of `echo`, `printf` or
/// `sleep`. Any other program, an extension's among them, could judge the
/// number itself, and the stand-in is not the number the shell computes.
fn printed(chars: &[char], spans: &[ShellCommandSubstitution], open: usize) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut begins = 0;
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
