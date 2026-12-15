//! Literal text produced by one double-quoted command substitution.

use super::commit_message::{self, Message};
use crate::shell_structure::{extract_heredocs, ShellCommandSubstitution};

const MAX_HEREDOC_VALUE_CHARS: usize = 4096;

/// A heredoc with a quoted delimiter is literal data, and a bare `cat` prints
/// what it reads unchanged, so the value is known here exactly rather than
/// approximated. The text is therefore written in place of the substitution as
/// it is, not as a stand-in: every screen downstream then reads the words the
/// shell itself would pass.
///
/// That holds only inside the double quotes. There the value is one word and
/// nothing in it is split, matched or expanded, so its characters reach the
/// program as they are written. Unquoted, the same value would be split on
/// whitespace and matched as a pattern, so the form is not recognised there.
///
/// The outer heredoc scan steps over a command substitution whole, so the
/// heredoc inside one is read from the substitution's own text. Everything
/// outside that heredoc has to be the word `cat` and whitespace, which leaves
/// nowhere for a second `<<`, a redirect or another command to hide.
///
/// As the value of `git commit -m`, the message keeps its shape and each
/// character it may not carry is written as `_` (`commit_message`).
pub(super) fn heredoc_value(
    chars: &[char],
    quote_scan: &[char],
    substitution: &ShellCommandSubstitution,
    slot: Option<Message>,
) -> Option<String> {
    let message = slot.is_some();
    if substitution.kind != "dollar" || !double_quoted_word(quote_scan, substitution, message) {
        return None;
    }
    let inner: String = chars
        .get(substitution.body_start..substitution.body_end)?
        .iter()
        .collect();
    let length = inner.chars().count();
    let heredocs = extract_heredocs(&inner);
    let [heredoc] = &heredocs[..] else {
        return None;
    };
    // A body that runs to the end never met its delimiter, so the text the
    // `cat` reads is not the text here.
    if !heredoc.quoted || heredoc.strip_tabs || heredoc.body_end >= length {
        return None;
    }
    let inner: Vec<char> = inner.chars().collect();
    // `cat`, then the operator, then nothing but the body and its delimiter.
    if text_between(&inner, 0, heredoc.operator_start)?.trim() != "cat"
        || !text_between(&inner, heredoc.declaration_end, heredoc.body_start)?
            .chars()
            .all(char::is_whitespace)
        || !text_between(&inner, heredoc.end, length)?
            .chars()
            .all(char::is_whitespace)
    {
        return None;
    }
    let body = &heredoc.body;
    // A proven GitHub text flag reads the entire literal as prose. The
    // enclosing command byte limit still bounds the scan and projection.
    if (!matches!(slot, Some(Message::GitHub)) && body.chars().count() > MAX_HEREDOC_VALUE_CHARS)
        || !(message || body.chars().all(message_character))
    {
        return None;
    }
    let value = commit_message::projected(body, message_character);
    // A substitution drops every line break at the end of what it read.
    Some(value.trim_end_matches('\n').to_owned())
}

/// The text `printf 'FORMAT'` prints, when that is the whole of the
/// double-quoted value of `git commit -m`.
///
/// It is the other shape an agent writes to hand a multi-line message to
/// `git commit -m`: `"$(printf 'Subject\n\nCo-Authored-By: ...')"`. A
/// single-quoted format is literal to the shell, and with no arguments the
/// only things `printf` reads in it are its escapes and conversions. This
/// reads exactly one single-quoted format and nothing after it, and accepts
/// only `\n` and `%%` there: any other escape (`\x41`, `\0101`, `\c`) or
/// conversion (`%s`, `%b`) prints something this would have to compute, so
/// the substitution stays opaque. A format that starts with `-` would be read
/// as an option.
///
/// The value is then written as the heredoc form writes it: each character
/// the message may not carry becomes `_` (`commit_message`).
pub(super) fn printf_value(
    chars: &[char],
    quote_scan: &[char],
    substitution: &ShellCommandSubstitution,
    message: bool,
) -> Option<String> {
    if !message
        || substitution.kind != "dollar"
        || !double_quoted_word(quote_scan, substitution, message)
    {
        return None;
    }
    let inner: String = chars
        .get(substitution.body_start..substitution.body_end)?
        .iter()
        .collect();
    // Only the shell's own blanks may surround the command: a no-break space
    // after the closing quote is part of the word and `printf` prints it.
    let format = inner
        .trim_matches([' ', '\t', '\n'])
        .strip_prefix("printf")?
        // Only blanks: a newline here ends `printf` and starts a command.
        .strip_prefix([' ', '\t'])?
        .trim_start_matches([' ', '\t'])
        .strip_prefix('\'')?
        .strip_suffix('\'')?;
    if format.contains('\'')
        || format.starts_with('-')
        || format.chars().count() > MAX_HEREDOC_VALUE_CHARS
    {
        return None;
    }
    let mut value = String::with_capacity(format.len());
    let mut characters = format.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => match characters.next()? {
                'n' => value.push('\n'),
                _ => return None,
            },
            '%' => match characters.next()? {
                '%' => value.push('%'),
                _ => return None,
            },
            other => value.push(other),
        }
    }
    let value = commit_message::projected(&value, message_character);
    // A substitution drops every line break at the end of what it read.
    Some(value.trim_end_matches('\n').to_owned())
}

/// A character the value may carry into the double-quoted word as it is.
///
/// An apostrophe is literal inside double quotes, so `it's` or `'in'` reaches
/// the program as written: the projection is the command an agent would get
/// by typing the message out. `"`, `` ` ``, `$` and `\` would end the word or
/// reopen the shell there, and the screens downstream read a pattern
/// character as a glob, so those stay refused, or are written as `_` in a
/// `git commit -m` message.
fn message_character(character: char) -> bool {
    character == '\n'
        || character == ' '
        || (character.is_ascii_graphic()
            && !matches!(
                character,
                '"' | '`' | '$' | '\\' | '*' | '?' | '[' | ']' | '{' | '}' | '~'
            ))
}

/// Whether the substitution is the whole of one double-quoted word, so its
/// value stands where the substitution stood and the shell neither splits
/// nor globs it.
///
/// `chars` is the heredoc-masked text, which keeps every character's index.
/// A quote inside a heredoc body is data the shell never reads as syntax, so
/// scanning the raw command would carry that quote into the state this walk
/// tracks and could read an unquoted substitution as a quoted word.
fn double_quoted_word(
    chars: &[char],
    substitution: &ShellCommandSubstitution,
    message: bool,
) -> bool {
    let Some(opens) = substitution.start.checked_sub(1) else {
        return false;
    };
    // Which quote opens the word is the shell's own state, not the character
    // in front of the substitution. `" "$(...)" "` puts a `"` there too, but
    // that one closes a quoted space and leaves the substitution unquoted, so
    // its value would be spliced in as code rather than as one word.
    let (mut single, mut double, mut escaped, mut opened_at) = (false, false, false, None);
    for (at, &character) in chars[..substitution.start].iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => {
                double = !double;
                opened_at = double.then_some(at);
            }
            _ => {}
        }
    }
    if !double || opened_at != Some(opens) || chars.get(substitution.end) != Some(&'"') {
        return false;
    }
    let before = commit_message::quoted_word_start(chars, opens, message)
        .checked_sub(1)
        .map(|at| chars[at])
        .is_none_or(|character| character.is_ascii_whitespace());
    let after = chars
        .get(substitution.end + 1)
        .is_none_or(|character| character.is_ascii_whitespace());
    before && after
}

/// The text between two character offsets, or `None` when either is out of
/// range or they are the wrong way round.
fn text_between(chars: &[char], from: usize, to: usize) -> Option<String> {
    (from <= to)
        .then(|| chars.get(from..to))
        .flatten()
        .map(|slice| slice.iter().collect())
}
