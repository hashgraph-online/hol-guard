//! A part of a kept value, printed: `head=$(git rev-parse HEAD); echo "${head:0:9}"`.
//!
//! An agent shortens a commit id, drops a leading `v` or counts characters
//! before it shows a value. As an argument of `echo` the shortened text is
//! shown and never read as a program, an operand or a target, so it is as
//! harmless as the whole value, which the judged command already printed.
//!
//! Only forms that name everything they use in the text are read: a slice
//! between written numbers, a length, a trim of a plain pattern and a plain
//! default. An offset that is a name is arithmetic, which can run a command
//! through a subscript. `:=` sets the name and `:?` can end the shell, and a
//! pattern or default that expands anything runs what it holds.

/// The range such an expansion covers when the name at `at`, `length`
/// characters long, stands in an unescaped one.
pub(super) fn part(chars: &[char], at: usize, length: usize) -> Option<(usize, usize)> {
    let counted = at > 0 && chars[at - 1] == '#';
    let brace = at.checked_sub(if counted { 2 } else { 1 })?;
    let start = brace.checked_sub(1)?;
    if chars[brace] != '{' || chars[start] != '$' || start > 0 && chars[start - 1] == '\\' {
        return None;
    }
    let from = at + length;
    let close = from + chars.get(from..)?.iter().position(|c| *c == '}')?;
    let rest: String = chars[from..close].iter().collect();
    let read = if counted {
        rest.is_empty()
    } else {
        names_a_part(&rest)
    };
    read.then_some((start, close + 1))
}

/// Whether `rest`, what an expansion holds between its name and its `}`, is a
/// slice, a trim or a default that names everything it uses.
pub(in crate::pretool) fn names_a_part(rest: &str) -> bool {
    sliced(rest) || trimmed(rest) || defaulted(rest)
}

/// `:0:9`, `:4`, `: -7` or `:0:-1`. Only an offset needs the blank in front
/// of its minus sign, because `:-` opens a default.
fn sliced(rest: &str) -> bool {
    let number = |text: &str| {
        (1..=6).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit())
    };
    let offset = |text: &str| number(text.strip_prefix(" -").unwrap_or(text));
    let count = |text: &str| {
        number(
            text.trim_start_matches(' ')
                .strip_prefix('-')
                .unwrap_or(text),
        )
    };
    rest.strip_prefix(':')
        .is_some_and(|rest| match rest.split_once(':') {
            Some((from, length)) => offset(from) && count(length),
            None => offset(rest),
        })
}

/// `#v`, `##*/`, `%.md` or `%%.*`.
fn trimmed(rest: &str) -> bool {
    ["##", "#", "%%", "%"]
        .iter()
        .find_map(|trim| rest.strip_prefix(trim))
        .is_some_and(|pattern| {
            !pattern.is_empty() && pattern.chars().all(|c| plain(c) || matches!(c, '*' | '?'))
        })
}

/// `:-none` or `-none`.
fn defaulted(rest: &str) -> bool {
    rest.strip_prefix(":-")
        .or_else(|| rest.strip_prefix('-'))
        .is_some_and(|word| word.chars().all(plain))
}

/// A character that means itself in a pattern and in a default.
fn plain(character: char) -> bool {
    character.is_ascii_alphanumeric() || "._-/,+@".contains(character)
}

#[cfg(test)]
#[path = "chain_literals_assigned_printed_tests.rs"]
mod tests;
