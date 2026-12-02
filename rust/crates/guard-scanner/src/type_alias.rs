//! A type alias declaration, not a credential assignment.
//!
//! Source that models a lexer or an auth flow names its types after what they
//! carry: `pub(crate) type Token = (String, bool);`, `export type ApiKey =
//! string;`, `typealias Token = String`, `using Token = std::string;`. The
//! credential assignment rule matches the name and the `=`, but what follows
//! the keyword `type`, `typealias` or `using` is a type, never a value: no
//! program reads a secret out of it.
//!
//! The keyword must lead the line (after visibility and export words, and any
//! line number a numbered listing adds), the name must be a plain identifier
//! with at most generic parameters, and the whole right-hand side must read
//! as a type: identifiers, paths, brackets and type operators. A quoted
//! literal is accepted only as a short lowercase word with no digit, as in a
//! literal union (`type TokenKind = "access" | 'refresh';`). A word holding
//! a digit passes only as letters with at most three trailing digits (`u8`,
//! `Int32`, `float64`); any other digit-bearing word reads as a piece of a token,
//! not a type name.

use regex::Regex;
use std::sync::LazyLock;

/// The start of a line up to the declaring keyword.
static DECLARATION_LEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^\s*(?:\d+[:\t-]\s*)?",
        r"(?:(?:pub(?:\([^)]*\))?|export|declare|public|private|protected|internal|fileprivate)\s+)*",
        r"(?:type|typealias|using)\s+$",
    ))
    .expect("declaration lead rule must compile")
});

/// The alias name, with generic parameters at most (`Token<'a, T>`, `Key[T]`).
static ALIAS_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*(?:<[A-Za-z0-9_',:\s]*>|\[[A-Za-z0-9_,:\s]*\])?\s*$")
        .expect("alias name rule must compile")
});

/// A quoted member of a literal union: a short lowercase word.
static LITERAL_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:"[a-z][a-z_-]{0,23}"|'[a-z][a-z_-]{0,23}')$"#)
        .expect("literal word rule must compile")
});

/// A word that holds a digit and still reads as a type name: letters with
/// at most three trailing digits (`u8`, `i128`, `Int32`, `float64`, `H256`).
static DIGIT_TYPE_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_]*[A-Za-z][0-9]{1,3}$").expect("digit type word rule must compile")
});

/// The longest word that holds a digit and still reads as a type name.
const DIGIT_WORD_LIMIT: usize = 12;

/// The longest word of any kind that still reads as a type name.
const WORD_LIMIT: usize = 40;

pub(crate) fn is_type_alias(matched: &str, preceding: &str, rest_of_line: &str) -> bool {
    let Some(index) = matched.find('=') else {
        return false;
    };
    if matched[..index].contains(':') {
        return false;
    }
    let line = &preceding[preceding.rfind('\n').map_or(0, |at| at + 1)..];
    if !DECLARATION_LEAD.is_match(line) || !ALIAS_NAME.is_match(&matched[..index]) {
        return false;
    }
    let rest = rest_of_line.split('\n').next().unwrap_or_default();
    let value = format!("{}{}", &matched[index + 1..], rest);
    reads_as_type(value.trim())
}

/// Whether the right-hand side of the alias reads as a type.
///
/// One pass from the left reads each quote. A quote that closes on the line
/// around a short lowercase word is a literal (`'access-token'`). Otherwise
/// `'a` followed by anything but a closing quote is a Rust lifetime, and any
/// other quote fails. Reading quotes in order keeps a lifetime-shaped piece
/// inside a literal part of that literal.
fn reads_as_type(value: &str) -> bool {
    if value.is_empty() || value.contains(['`', '$', '\\']) {
        return false;
    }
    let chars: Vec<char> = value.chars().collect();
    let mut outside = String::with_capacity(value.len());
    let mut index = 0;
    while index < chars.len() {
        let character = chars[index];
        if character != '"' && character != '\'' {
            outside.push(character);
            index += 1;
            continue;
        }
        let name_end = (index + 1..chars.len())
            .find(|&at| !(chars[at].is_ascii_alphanumeric() || chars[at] == '_'))
            .unwrap_or(chars.len());
        let close = (index + 1..chars.len()).find(|&at| chars[at] == character);
        let literal = close.is_some_and(|close| {
            LITERAL_WORD.is_match(&chars[index..=close].iter().collect::<String>())
        });
        let lifetime = character == '\''
            && !literal
            && chars
                .get(index + 1)
                .is_some_and(|next| next.is_ascii_lowercase() || *next == '_')
            && chars.get(name_end) != Some(&'\'');
        if lifetime {
            outside.push(' ');
            index = name_end;
            continue;
        }
        let Some(close) = close.filter(|_| literal) else {
            return false;
        };
        outside.push(' ');
        index = close + 1;
    }
    // A function type's arrow (`Fn() -> String`, `() -> String`) is type
    // syntax; a bare `-`, `+` or `/` is not.
    let outside = outside.replace("->", " ");
    outside.chars().all(|character| {
        character.is_ascii_alphanumeric()
            || character.is_ascii_whitespace()
            || "_:<>()[]{},;&*|?!.=".contains(character)
    }) && outside
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .all(reads_as_type_word)
}

/// Whether one word of the right-hand side reads as a type name rather than
/// a piece of a token.
fn reads_as_type_word(word: &str) -> bool {
    if !word.chars().any(|character| character.is_ascii_digit()) {
        return word.len() <= WORD_LIMIT;
    }
    word.len() <= DIGIT_WORD_LIMIT && DIGIT_TYPE_WORD.is_match(word)
}

#[cfg(test)]
#[path = "type_alias_tests.rs"]
mod tests;
