//! Whether a print adds text of its own to a substituted value, or shows the
//! value as a whole quoted word, and whether a `printf` format only prints
//! its arguments as text.

use crate::shell_structure::ShellCommandSubstitution;

/// Whether the value stands in one complete double-quoted word, as in `echo
/// "$(git rev-parse HEAD)"`, `echo "$(git rev-parse --short HEAD) $(date)"`
/// or `printf '%s\n' "[$(date)]"`.
///
/// Such a print shows what the inner commands print alone, with at most some
/// punctuation around it. The caller judges each inner command as a command of
/// its own before the projection is used, so the print reaches nothing they do
/// not. The opening quote must follow a word break and the closing quote must
/// end the word, so no value is ever glued to an option or to the `printf`
/// format. The caller has already found the `printf` format as an earlier
/// word: `printf "$(cat f)"` makes the value the format and keeps review.
pub(super) fn whole_quoted_value(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    substitution: &ShellCommandSubstitution,
) -> bool {
    let (mut single, mut escaped) = (false, false);
    // Where the double-quoted run the walk is in opened.
    let mut opened = None;
    for (at, &character) in chars.iter().enumerate() {
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if !single => escaped = true,
            '\'' if opened.is_none() => single = !single,
            '"' if !single => {
                let Some(open) = opened.take() else {
                    opened = Some(at);
                    continue;
                };
                if at < substitution.end {
                    continue;
                }
                // An escaped blank or line break keeps the quote glued to the
                // word before it.
                let starts_word = open.checked_sub(1).is_some_and(|before| {
                    let slashes = chars[..before].iter().rev().take_while(|&&c| c == '\\');
                    chars[before].is_ascii_whitespace() && slashes.count() % 2 == 0
                });
                let ends_word = chars.get(at + 1).is_none_or(|next| {
                    next.is_ascii_whitespace() || matches!(next, ';' | '&' | '|')
                });
                // `"${X:-$(cmd)}"` expands more than the value, so it keeps
                // the reading every other default gets. A `$` before a blank or
                // the closing quote is text.
                let expands = (open..at).any(|inner| {
                    chars[inner] == '$'
                        && inner + 1 < at
                        && !chars[inner + 1].is_ascii_whitespace()
                        && !spans
                            .iter()
                            .any(|span| span.start <= inner && inner < span.end)
                });
                return open < substitution.start && starts_word && ends_word && !expands;
            }
            _ => {}
        }
    }
    false
}

/// Whether the print adds text of its own to the value, as in `echo
/// "version: $(...)"` or `printf 'lines: %s\n' "$(...)"`.
///
/// A bare `printf '%s' "$(cat f)"` or `echo "$(cat f)"` adds no label, so
/// this check returns false for it; the caller accepts that shape only
/// through [`whole_quoted_value`]. The label is looked for from the print's
/// first argument to the quote that closes the value.
/// Echo options, printf conversions, escapes, quotes and other substitutions
/// are not a label.
pub(super) fn labelled(
    chars: &[char],
    spans: &[ShellCommandSubstitution],
    begins: usize,
    substitution: &ShellCommandSubstitution,
    printf: bool,
) -> bool {
    let mut close = None;
    let mut escaped = false;
    for (at, &character) in chars.iter().enumerate().skip(substitution.end) {
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            continue;
        }
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == '"' {
            close = Some(at);
            break;
        }
    }
    let Some(close) = close else {
        return false;
    };
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    for (at, &character) in chars.iter().enumerate().take(close).skip(begins) {
        if spans.iter().any(|span| span.start <= at && at < span.end) {
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            // An escape is not a label, quoted or not: printf reads `\n`
            // in its format as a newline.
            '\\' => escaped = true,
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            c if c.is_ascii_whitespace() && !single && !double => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    let mut words = words.as_slice();
    while let Some((first, rest)) = words.split_first() {
        if matches!(first.as_str(), "do" | "then" | "else" | "!") {
            words = rest;
        } else {
            break;
        }
    }
    words
        .iter()
        .skip(1)
        .filter(|word| printf || !word.starts_with('-'))
        .any(|word| {
            let text = if printf {
                without_conversions(word)
            } else {
                word.clone()
            };
            text.chars().any(char::is_alphanumeric)
        })
}

/// Whether every conversion in a printf `format` only prints its argument
/// as text.
///
/// zsh evaluates the argument of a numeric conversion (`%d`, `%x`, `%f`, ...)
/// and of a `*` width or precision as an arithmetic expression, which can
/// assign a variable or run a command substitution held in the value. zsh's
/// `%n` stores a count in the variable its argument names, and a length
/// modifier (`%ls`) is syntax this scan does not read. Each of these keeps
/// the print out of the display slot. `%%` is a literal percent.
pub(crate) fn plain_format(format: &str) -> bool {
    let mut characters = format.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '%' {
            continue;
        }
        while characters
            .next_if(|c| matches!(c, '-' | '+' | ' ' | '#' | '0'..='9' | '.'))
            .is_some()
        {}
        if characters.next_if(|c| "%bcqs".contains(*c)).is_none() {
            return false;
        }
    }
    true
}

/// `word` with its printf conversions (`%s`, `%-10.3d`, `%%`) removed.
fn without_conversions(word: &str) -> String {
    let mut text = String::with_capacity(word.len());
    let mut characters = word.chars().peekable();
    while let Some(character) = characters.next() {
        if character != '%' {
            text.push(character);
            continue;
        }
        while characters
            .next_if(|c| matches!(c, '-' | '+' | ' ' | '#' | '0'..='9' | '.' | '*'))
            .is_some()
        {}
        if characters
            .next_if(|c| c.is_ascii_alphabetic() || *c == '%')
            .is_none()
        {
            text.push(character);
        }
    }
    text
}
