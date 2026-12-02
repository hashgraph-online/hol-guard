//! A source line kept as one string in a list of lines.
//!
//! Generators, notebooks and render templates store code one line per string:
//! a JSON array of template lines, a notebook cell's `source` list, a Python
//! list of lines. Printing such a file shows every line wrapped in quotes,
//! often with a trailing escaped line break and a comma. The wrapper sits
//! where the credential assignment rule reads the end of the value, so a line
//! that copies a credential from a field, reads it from the environment or
//! computes it was judged with a quote and a comma glued to its value, and
//! none of the exemptions that clear the bare line applied. Reading the
//! generated extension source an adapter renders was flagged as a leak.
//!
//! The line counts as wrapped when, after optional indentation, list or call
//! brackets and one quoted key with a colon, a single string runs to the end
//! of the line, followed only by closing punctuation. The string's escapes
//! are decoded and the decoded text is scanned again with the same rule, so a
//! literal credential inside the string is still found. An escape the decoder
//! does not read as written text (`\u`, `\x`, an octal digit), an unclosed
//! string, or anything after the closing quote besides `,`, `;` and closing
//! brackets keeps the match.

/// Lines longer than this are not decoded.
const MAX_LINE_BYTES: usize = 4096;

/// Whether `matched` sits in a line kept as one string whose decoded text
/// holds nothing `flagged` reports. `preceding` is the text before the
/// match and `rest_of_line` the text after it up to the line break.
pub(crate) fn is_clean(
    matched: &str,
    preceding: &str,
    rest_of_line: &str,
    flagged: impl Fn(&str) -> bool,
) -> bool {
    // A line over the cap is never decoded, so look back no further than
    // the cap and copy nothing when the line cannot fit.
    let mut window = preceding.len().saturating_sub(MAX_LINE_BYTES + 1);
    while !preceding.is_char_boundary(window) {
        window += 1;
    }
    let line_start = match preceding[window..].rfind(['\n', '\r']) {
        Some(at) => window + at + 1,
        None if window == 0 => 0,
        None => return false,
    };
    let head = &preceding[line_start..];
    if head.len() + matched.len() + rest_of_line.len() > MAX_LINE_BYTES {
        return false;
    }
    let line = format!("{head}{matched}{rest_of_line}");
    unwrapped(&line, head.len()).is_some_and(|inner| !flagged(&inner))
}

/// The decoded text of `line` when the whole line is one string literal
/// and the match at byte `match_start` starts at its opening quote or
/// inside it, or `None` otherwise. A match that starts before the string,
/// such as a quoted key with a quoted value (`"token": "..."`), is judged as
/// written.
fn unwrapped(line: &str, match_start: usize) -> Option<String> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    let body = skip_key(skip_openers(line));
    if match_start < line.len() - body.len() {
        return None;
    }
    let quote = body
        .chars()
        .next()
        .filter(|c| matches!(c, '"' | '\'' | '`'))?;
    let mut decoded = String::new();
    let mut characters = body[1..].char_indices();
    while let Some((at, character)) = characters.next() {
        if character == quote {
            return closes_line(&body[1 + at + 1..]).then_some(decoded);
        }
        if character != '\\' {
            decoded.push(character);
            continue;
        }
        let (_, escaped) = characters.next()?;
        decoded.push(match escaped {
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            '"' | '\'' | '`' | '\\' | '/' => escaped,
            _ => return None,
        });
    }
    None
}

/// The line after its indentation and any `[` or `(` that opens a list.
fn skip_openers(line: &str) -> &str {
    line.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '[' | '('))
}

/// The text after one leading `"key":`, as in `"source": "..."`; the text
/// unchanged when it does not start with one.
fn skip_key(text: &str) -> &str {
    let Some(after_open) = text.strip_prefix('"') else {
        return text;
    };
    let Some(end) = after_open.find(['"', '\\']) else {
        return text;
    };
    if !after_open[end..].starts_with('"') {
        return text;
    }
    let after_key = after_open[end + 1..].trim_start();
    match after_key.strip_prefix(':') {
        Some(value) if value.trim_start().starts_with(['"', '\'', '`']) => value.trim_start(),
        _ => text,
    }
}

/// Whether only closing punctuation follows the string's closing quote.
fn closes_line(tail: &str) -> bool {
    tail.chars()
        .all(|c| c.is_whitespace() || matches!(c, ',' | ';' | ']' | ')' | '}'))
}

#[cfg(test)]
#[path = "string_wrapped_line_tests.rs"]
mod tests;
