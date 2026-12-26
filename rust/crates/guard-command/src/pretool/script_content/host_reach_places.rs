//! The strings of a local module that name a place, leaving out the ones that
//! name one only for a reader.
//!
//! A lexer's operator table holds `'~'`, a parser's escape table `'\\'`, and
//! a template library's documentation says `'..'` is refused. Read as paths
//! they are the home directory, a drive's root and the parent directory, and a
//! program that imported such a module was held for them. Here
//!
//! - a symbol names a place only when a call that opens or expands a path is
//!   given it, and `'..'` does not when it is only looked for (`'..' in name`);
//! - the backslashes a pattern starts with (`r'\\.'`) name one only when a host
//!   and a share follow them;
//! - a docstring names one only when some source names a docstring reader.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use super::super::docstrings;
use super::paths::{literal_reaches, path_call_before, root_alone};
use super::{joins, literals, Literal};

/// The names that hand a docstring back when a source spells them.
static DOCSTRING_READER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"__doc__|\b(?:getdoc|func_doc|co_consts|get_docstring|doctest|pydoc|render_doc)\b",
        r"|\bgetsource(?:lines|file)?\b|\bhelp\s*\(",
    ))
    .unwrap()
});

/// Whether the code of any of `sources` names a docstring reader.
pub(super) fn docstrings_named<S: AsRef<str>>(sources: &[S]) -> bool {
    sources.iter().any(|source| {
        DOCSTRING_READER.is_match(&docstrings::without_docstring_text(source.as_ref()))
    })
}

/// Whether a string literal in `code`, alone or joined to the ones beside
/// it, names a place outside the workspace. A literal whose value the scan
/// cannot resolve counts, as does any reading of a formatted string that
/// reaches outside. Docstrings are skipped unless `keep_docstrings`.
pub(super) fn names_place(code: &str, keep_docstrings: bool) -> bool {
    let mut reaches = false;
    let mut found = literals(code, &mut reaches);
    if reaches {
        return true;
    }
    if !keep_docstrings {
        found = docstrings::without(
            code,
            found,
            |literal| (literal.start, literal.end),
            |_| true,
        );
    }
    let mut index = 0;
    while index < found.len() {
        let mut last = index;
        while found
            .get(last + 1)
            .is_some_and(|next| joins(&code[found[last].end..next.start]))
        {
            last += 1;
        }
        let chain = &found[index..=last];
        let mut joined = String::new();
        for literal in chain {
            let Some(value) = literal.value.as_deref() else {
                return true;
            };
            let reaches = if symbol(value) {
                opened(code[..literal.start].trim_end())
            } else {
                !looked_for(code, literal, value) && literal_reaches(&without_escapes(value))
            };
            if reaches {
                return true;
            }
            joined.push_str(value);
        }
        let joined = if code[..chain[0].start].trim_end().ends_with('+') {
            joined.trim_start_matches('/')
        } else {
            joined.as_str()
        };
        if chain.len() > 1 && !symbol(joined) && literal_reaches(&without_escapes(joined)) {
            return true;
        }
        index = last + 1;
    }
    false
}

/// A string that is only `~` (with digits after it, a JSON pointer's escape),
/// `/` or a run of backslashes.
fn symbol(value: &str) -> bool {
    root_alone(value)
        || value
            .strip_prefix('~')
            .is_some_and(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Whether the text before a literal ends in a call that opens the path it is
/// given or expands `~` in it.
fn opened(before: &str) -> bool {
    path_call_before(before)
        || before
            .strip_suffix('(')
            .is_some_and(|call| call.trim_end().ends_with("expanduser"))
}

/// Whether `literal` is a `..` the code only looks for in, or compares with,
/// another string (`'..' in name`, `part == '..'`).
fn looked_for(code: &str, literal: &Literal, value: &str) -> bool {
    let before = code[..literal.start].trim_end();
    let after = code[literal.end..].trim_start();
    value == ".."
        && (["==", "!="]
            .iter()
            .any(|sign| before.ends_with(sign) || after.starts_with(sign))
            || ["in ", "not in "]
                .iter()
                .any(|word| after.starts_with(word)))
}

/// `value` without the backslashes that start a word of it, unless a host and
/// a share follow them (`\\\\host\\share`): what a pattern or an escape table
/// holds (`\\\\.`, `\\\\n`) names no network path.
fn without_escapes(value: &str) -> Cow<'_, str> {
    if !value.contains(r"\\") {
        return Cow::Borrowed(value);
    }
    let shares = |rest: &str| {
        let host = rest
            .find(|c: char| !(c.is_alphanumeric() || "._-$?".contains(c)))
            .unwrap_or(rest.len());
        host > 0 && rest[host..].starts_with(['\\', '/'])
    };
    Cow::Owned(
        value
            .split_inclusive(|c: char| c.is_whitespace() || c == '=')
            .map(|word| {
                let rest = word.trim_start_matches('\\');
                if word.starts_with(r"\\") && !shares(rest) {
                    rest
                } else {
                    word
                }
            })
            .collect(),
    )
}

#[cfg(test)]
#[path = "host_reach_places_tests.rs"]
mod tests;
