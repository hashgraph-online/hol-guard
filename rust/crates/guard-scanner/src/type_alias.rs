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
//! literal union (`type TokenKind = "access" | "refresh";`), and a long
//! identifier holding a digit is read as a token, not a type name.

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

/// A Rust lifetime (`'a`, `'static`), which is not a quote.
static LIFETIME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"'[a-z_][a-z0-9_]*\b").expect("lifetime rule must compile"));

/// A quoted literal, double or single.
static QUOTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""[^"\n]*"|'[^'\n]*'"#).expect("quoted literal rule must compile")
});

/// Identifiers that are long and hold a digit read as a token.
const LONG_IDENTIFIER: usize = 20;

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
fn reads_as_type(value: &str) -> bool {
    if value.is_empty() || value.contains(['`', '$', '\\']) {
        return false;
    }
    let without_lifetimes = LIFETIME.replace_all(value, "");
    let mut literals_ok = true;
    let without_literals = QUOTED.replace_all(&without_lifetimes, |quoted: &regex::Captures| {
        literals_ok &= LITERAL_WORD.is_match(&quoted[0]);
        " "
    });
    literals_ok
        && !without_literals.contains(['"', '\''])
        && without_literals.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || character.is_ascii_whitespace()
                || "_:<>()[]{},;&*|?!.=-+/".contains(character)
        })
        && without_literals
            .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
            .all(|word| word.len() < LONG_IDENTIFIER || !word.chars().any(|c| c.is_ascii_digit()))
}

#[cfg(test)]
#[path = "type_alias_tests.rs"]
mod tests;
