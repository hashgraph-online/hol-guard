//! Source lines that name a credential without holding one.
//!
//! The credential assignment rule reads a credential word and the text after
//! its `:` or `=`. Four ordinary source shapes put no secret there:
//!
//! - a comment that explains a value in a sentence (`// Lease token: which
//!   worker holds the lease`);
//! - a regular expression that looks for the name itself
//!   (`toMatch(/[^_]token:/)`), where the "value" is the closing slash;
//! - a ternary whose first branch is a quoted name ending in a credential
//!   word (`kind: isEmail ? 'reset-token' : 'invite'`), where the `:` is the
//!   ternary's and the second branch is a short plain label;
//! - a test double typed with generics (`getToken: vi.fn<() => string>()`).
//!
//! Each shape is read narrowly. A quoted literal in the generic call, digits
//! in a ternary label, or a comment value that does not open as a sentence
//! keeps the finding.

use regex::Regex;
use std::sync::LazyLock;

use crate::code_value::environment_style_key;
use crate::line_view::LineView;

/// The longest ternary label read as a plain name rather than a value.
const MAX_LABEL: usize = 40;

/// How much text before or after a match the shapes read. Each check is
/// bounded so a long line of repeated matches stays linear.
const WINDOW: usize = 256;

/// The longest word of an explaining comment.
const MAX_WORD: usize = 24;

/// Text in front of a credential word that names it in a comment sentence:
/// an optional listing prefix (`12:`, `12#AB12:`), a comment marker, and
/// plain words.
static COMMENT_LEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[^\s:]+:)?\s*(?:\d+(?:#[0-9A-Za-z]+)?[:\t|-])?\s*(?://+|#+|\*+|/\*+|--)\s+(?:[A-Za-z][A-Za-z-]*\s+)*$")
        .expect("comment lead rule must compile")
});

/// Words that open an explaining clause. A passphrase of ordinary words
/// (`password: correct horse battery staple`) does not start with one.
static CLAUSE_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:which|who|whose|what|when|where|how|is|are|was|were|will|must|should|can|may|",
        r"does|holds|names|identifies|marks|comes|lives|expires|stays|keeps|lets|means|binds)$",
    ))
    .expect("clause word rule must compile")
});

/// An open regular expression literal in front of the name: a `/` after an
/// opening bracket, `=`, `,` or `:` with no space or slash since.
static OPEN_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[(=,:]\s*/[^/\s]*$").expect("open pattern rule must compile"));

/// A call with generic arguments and no literal, numeric or quoted, in it.
static GENERIC_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^[A-Za-z_][A-Za-z_]*(?:\.[A-Za-z_][A-Za-z_]*)*<[^"'`0-9]*>\([^"'`0-9]*\)[;,)]*\s*$"#,
    )
    .expect("generic call rule must compile")
});

/// Whether the credential assignment `matched` sits in one of the source
/// shapes this module reads. `line` holds the text around the match.
pub(crate) fn is_annotation(matched: &str, line: &LineView<'_>) -> bool {
    let Some(index) = matched.find([':', '=']) else {
        return false;
    };
    let (key, value) = (&matched[..index], matched[index + 1..].trim());
    let before = line.line_before();
    let rest = line.rest_of_line();
    if before.len() > WINDOW || rest.len() > WINDOW {
        return false;
    }
    is_comment_sentence(key, &matched[index..], value, before, rest)
        || is_pattern_text(key, value, before)
        || is_ternary_label(key, value, before, rest)
        || is_generic_double(key, value, rest)
}

fn is_comment_sentence(key: &str, separator: &str, value: &str, before: &str, rest: &str) -> bool {
    separator.starts_with(':')
        && key.chars().all(|c| c.is_ascii_alphabetic())
        && !names_a_password(key)
        && COMMENT_LEAD.is_match(before)
        && CLAUSE_WORD.is_match(value)
        && is_sentence_tail(rest)
}

/// A password or passphrase in a comment is kept even when it reads as a
/// sentence: people write those down in words.
fn names_a_password(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    ["pass", "pwd", "pin"].iter().any(|word| key.contains(word))
}

/// Two or more further words and nothing else: each word plain lower case or
/// capitalised, no digits, and only sentence punctuation between them.
fn is_sentence_tail(rest: &str) -> bool {
    let mut words = 0usize;
    for word in rest.split([' ', '\t', ',', ';', '.', '(', ')', '\'', '-']) {
        if word.is_empty() {
            continue;
        }
        let mut chars = word.chars();
        let first = chars.next().is_some_and(|c| c.is_ascii_alphabetic());
        if !first || word.len() > MAX_WORD || !chars.all(|c| c.is_ascii_lowercase()) {
            return false;
        }
        words += 1;
    }
    words >= 2
}

fn is_pattern_text(key: &str, value: &str, before: &str) -> bool {
    !key.contains(['"', '\'', '`'])
        && OPEN_PATTERN.is_match(before)
        && value.contains('/')
        && !value.chars().any(|c| c.is_ascii_alphanumeric())
}

/// A quoted name opened right after a ternary `?`, closed by the key, with a
/// plain label as the other branch and nothing joined on after it.
fn is_ternary_label(key: &str, value: &str, before: &str, rest: &str) -> bool {
    // A ternary is written ` ? a : b`; a key glued to its `:` is an object
    // key, not a branch.
    if key.len() == key.trim_end().len() {
        return false;
    }
    let key = key.trim_end();
    let Some(quote) = key.chars().last().filter(|c| matches!(c, '"' | '\'' | '`')) else {
        return false;
    };
    let inside = &key[..key.len() - quote.len_utf8()];
    // The first branch is `opened` followed by `tail`: the quoted name may
    // open in front of the match or inside it.
    let (head, opened, tail) = match inside.rfind(quote) {
        Some(open) if inside[..open].trim().is_empty() => (before, &inside[open + 1..], ""),
        Some(open) => (&inside[..open], &inside[open + 1..], ""),
        None => match before.rfind(quote) {
            Some(open) => (&before[..open], &before[open + 1..], inside),
            None => return false,
        },
    };
    // The `?` stands alone with space on both sides, unlike a question mark
    // that ends a sentence.
    let Some(condition) = head.trim_end().strip_suffix('?') else {
        return false;
    };
    let spaced = head.len() > head.trim_end().len() && condition.ends_with(char::is_whitespace);
    spaced
        && !condition.trim_end().ends_with('?')
        && opened.len() + tail.len() <= MAX_LABEL
        && plain_words(opened)
        && plain_words(tail)
        && !(opened.is_empty() && tail.is_empty())
        && plain_label(value)
        && rest
            .trim_start()
            .chars()
            .next()
            .is_none_or(|c| matches!(c, ',' | ';' | ')' | '}' | ']'))
}

/// A quoted or bare branch, bounded by the existing short code-label policy.
fn plain_label(value: &str) -> bool {
    let value = value.trim_end_matches([',', ';', ')']);
    let inner = match value.chars().next() {
        Some(quote @ ('"' | '\'' | '`')) => value
            .strip_prefix(quote)
            .and_then(|v| v.strip_suffix(quote)),
        _ => Some(value),
    };
    inner.is_some_and(|inner| {
        !inner.is_empty() && plain_words(inner) && crate::code_expression::label(inner.as_bytes())
    })
}

/// Lower-case letters, spaces, `-` and `_` only.
fn plain_words(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_ascii_lowercase() || matches!(c, '-' | '_' | ' '))
}

fn is_generic_double(key: &str, value: &str, rest: &str) -> bool {
    !environment_style_key(key) && GENERIC_CALL.is_match(&format!("{value}{rest}"))
}
