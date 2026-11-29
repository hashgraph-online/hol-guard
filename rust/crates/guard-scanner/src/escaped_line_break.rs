//! A settings template written inside a string literal.
//!
//! Source files and tests keep whole `.env` templates in one string, with an
//! escaped line break (`\n`) between settings:
//! `"API_BASE_URL=http://localhost\nAPI_TOKEN=\nNODE_ENV=development\n"`.
//! The credential assignment rule stops an unquoted value only at a space or
//! quote, so `API_TOKEN=` took the escaped break and every setting after it as
//! its value. A constant named for what the template holds, such as
//! `EMPTY_CREDENTIALS = "API_TOKEN=\nNODE_ENV=development\n"`, had the whole
//! template read as its value. Reading such source was flagged as a leaked
//! token.
//!
//! The value is a template when the string, split at each escaped break,
//! holds only settings of the form `NAME=` or `NAME:` that are not
//! credentials themselves:
//!
//! - an unquoted value must start with the escaped break, so the setting it
//!   belongs to is empty;
//! - a quoted value must hold at least two settings.
//!
//! A bare word between breaks, an unclosed string, or any setting in the
//! template that holds a credential keeps the match.

use regex::Regex;
use std::sync::LazyLock;

/// The escaped line breaks a string literal spells.
const ESCAPED_BREAKS: [&str; 3] = ["\\r\\n", "\\n", "\\r"];

/// The most text after the match read as part of the same string.
const MAX_STRING_BYTES: usize = 4096;

/// The fewest settings a quoted value needs to read as a template.
const MIN_QUOTED_SETTINGS: usize = 2;

/// A setting line: a name, then `=` or `:`.
static SETTING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}[ \t]*[=:]").expect("setting rule must compile")
});

/// Whether the value of `matched` is a settings template that holds no
/// credential. `flagged` reports whether a line holds a credential
/// assignment of its own.
pub(crate) fn is_settings_template(
    matched: &str,
    rest_of_line: &str,
    flagged: impl Fn(&str) -> bool,
) -> bool {
    let Some(index) = matched.find(['=', ':']) else {
        return false;
    };
    let value = matched[index + 1..].trim_start_matches([' ', '\t']);
    if let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let joined = format!("{}{rest_of_line}", &value[1..]);
        let Some(end) = closing_quote(&joined, quote) else {
            return false;
        };
        let settings = settings(&joined[..end]);
        return settings.len() >= MIN_QUOTED_SETTINGS
            && joined[..end].contains('\\')
            && all_clean(&settings, &flagged);
    }
    if !ESCAPED_BREAKS
        .iter()
        .any(|escape| value.starts_with(escape))
    {
        return false;
    }
    let Some(end) = string_end(rest_of_line) else {
        return false;
    };
    all_clean(
        &settings(&format!("{value}{}", &rest_of_line[..end])),
        &flagged,
    )
}

/// The non-empty lines of `text` once each escaped break is a line break.
fn settings(text: &str) -> Vec<String> {
    let mut text = text.to_owned();
    for escape in ESCAPED_BREAKS {
        text = text.replace(escape, "\n");
    }
    text.split('\n')
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn all_clean(lines: &[String], flagged: &impl Fn(&str) -> bool) -> bool {
    lines
        .iter()
        .all(|line| SETTING.is_match(line) && !flagged(line))
}

/// Where an unquoted value's string ends: the first quote or blank, within
/// the bound.
fn string_end(rest: &str) -> Option<usize> {
    match rest
        .find(|character: char| character.is_whitespace() || matches!(character, '"' | '\'' | '`'))
    {
        Some(at) if at <= MAX_STRING_BYTES => Some(at),
        None if rest.len() <= MAX_STRING_BYTES => Some(rest.len()),
        _ => None,
    }
}

/// The offset of the quote that closes a string, skipping escaped
/// characters, within the bound. A line break first leaves it unclosed.
fn closing_quote(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (at, character) in text.char_indices() {
        if at > MAX_STRING_BYTES || matches!(character, '\r' | '\n') {
            return None;
        }
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == quote {
            return Some(at);
        }
    }
    None
}

#[cfg(test)]
#[path = "escaped_line_break_tests.rs"]
mod tests;
