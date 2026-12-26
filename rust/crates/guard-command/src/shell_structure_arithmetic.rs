//! Arithmetic that wraps a command substitution.
//!
//! `$(( $(ps -o ppid= -p 42) ))` evaluates the number the inner command
//! prints. The span scan read the three opening characters as a `$(`
//! substitution whose body was the subshell `( $(ps …) )`, so the command the
//! arithmetic runs was hidden inside a body no reader followed. When the text
//! between `$((` and its `))` holds only arithmetic and whole `$(…)`
//! substitutions, the scan steps inside instead, and each inner substitution
//! is read as its own span. Anything else keeps the old reading.

/// Where the scan resumes inside the `$((` at `start`, when that arithmetic
/// closes on its own `))` and holds at least one inner substitution.
///
/// An arithmetic assigned in front of a program, `X=$(( $(date +%s) )) gh pr
/// merge 17`, keeps the old reading: the program receives a value the text
/// does not hold, and a source that owns it keeps its evaluation failure.
pub(super) fn transparent_start(chars: &[char], start: usize) -> Option<usize> {
    let close = wrapping_close(chars, start)?;
    let prefixes = assignment_start(chars, start).is_some() && !ends_command(chars, start, close);
    (!prefixes).then_some(start + 3)
}

/// Where `NAME` starts when the `$((` at `open` is the value of a `NAME=`
/// word, bare or double-quoted: `n=$(( … ))` or `n="$(( … ))"`. A `=` inside
/// a quoted word, as in `echo "jobs=$(( … ))"`, assigns nothing.
pub(crate) fn assignment_start(chars: &[char], open: usize) -> Option<usize> {
    let quoted = open.checked_sub(1).is_some_and(|at| chars[at] == '"');
    let equals = open
        .checked_sub(1 + usize::from(quoted))
        .filter(|&at| chars[at] == '=')?;
    let start = (0..equals)
        .rev()
        .take_while(|&at| chars[at] == '_' || chars[at].is_ascii_alphanumeric())
        .last()?;
    let bounded = start
        .checked_sub(1)
        .is_none_or(|before| chars[before].is_ascii_whitespace() || ";&|(".contains(chars[before]));
    (bounded && !chars[start].is_ascii_digit()).then_some(start)
}

/// Whether the word holding the arithmetic at `open`, which closes at
/// `close`, ends its command: nothing but blanks follows it before a
/// separator, so an assignment it is the value of prefixes no program.
pub(crate) fn ends_command(chars: &[char], open: usize, close: usize) -> bool {
    let quoted = open.checked_sub(1).is_some_and(|at| chars[at] == '"');
    if quoted && chars.get(close + 1) != Some(&'"') {
        return false;
    }
    chars[close + 1 + usize::from(quoted)..]
        .iter()
        .find(|character| !matches!(character, ' ' | '\t'))
        .is_none_or(|&character| ";&|\n)".contains(character))
}

/// The index of the last `)` of the `$((` at `start`, when the arithmetic
/// holds only arithmetic and at least one whole `$(…)` substitution.
pub(crate) fn wrapping_close(chars: &[char], start: usize) -> Option<usize> {
    if chars.get(start) != Some(&'$')
        || chars.get(start + 1) != Some(&'(')
        || chars.get(start + 2) != Some(&'(')
    {
        return None;
    }
    let mut depth = 0usize;
    let mut substituted = false;
    let mut index = start + 3;
    while let Some(&character) = chars.get(index) {
        match character {
            '$' if chars.get(index + 1) == Some(&'(') => {
                if chars.get(index + 2) == Some(&'(') {
                    return None;
                }
                let (_, end) = super::heredoc_bodies::extract_parenthesized(chars, index + 2);
                if chars.get(end) != Some(&')') {
                    return None;
                }
                substituted = true;
                index = end + 1;
                continue;
            }
            '(' => depth += 1,
            ')' if depth == 0 => {
                return (substituted && chars.get(index + 1) == Some(&')')).then_some(index + 1);
            }
            ')' => depth -= 1,
            other
                if other.is_ascii_alphanumeric()
                    || " \t_+-*/%<>=!&|^~?:,[]#${}.".contains(other) => {}
            _ => return None,
        }
        index += 1;
    }
    None
}

#[cfg(test)]
#[path = "shell_structure_arithmetic_tests.rs"]
mod tests;
