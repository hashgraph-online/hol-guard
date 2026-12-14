//! Whether a print adds text of its own to a substituted value, or shows the
//! value as a whole quoted word, and whether a `printf` format only prints
//! its arguments as text.

use crate::shell_structure::ShellCommandSubstitution;

/// Whether the value is a whole double-quoted word of its own, as in `echo
/// "$(git rev-parse HEAD)"` or `printf '%s\n' "$(date)"`.
///
/// Such a print shows exactly what the inner command prints alone, which the
/// caller judges as a command of its own before the projection is used, so
/// it reaches nothing the inner command does not. The opening quote must
/// follow a word break and the closing quote must follow the substitution, so
/// the value is never glued to an option or to the `printf` format. A
/// `printf` must already have its format as an earlier word: `printf
/// "$(cat f)"` makes the value the format and keeps review.
pub(super) fn whole_quoted_value(
    chars: &[char],
    substitution: &ShellCommandSubstitution,
    printf: bool,
    words_before: usize,
) -> bool {
    let opens = substitution.start >= 2
        && chars[substitution.start - 1] == '"'
        && chars[substitution.start - 2].is_ascii_whitespace();
    let closes = chars.get(substitution.end) == Some(&'"')
        && chars
            .get(substitution.end + 1)
            .is_none_or(|next| next.is_ascii_whitespace() || matches!(next, ';' | '&' | '|'));
    opens && closes && (!printf || words_before >= 2)
}

/// Whether the print adds text of its own to the value, as in `echo
/// "version: $(...)"` or `printf 'lines: %s\n' "$(...)"`.
///
/// A bare `printf '%s' "$(cat f)"` or `echo "$(cat f)"` prints exactly what
/// the inner command would print alone, so the wrapper adds nothing but a
/// second layer around the read, and it keeps review. The label is looked
/// for from the print's first argument to the quote that closes the value.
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
