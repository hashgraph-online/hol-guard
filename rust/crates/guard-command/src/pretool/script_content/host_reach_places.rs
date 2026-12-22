//! The strings of a local module that name a place, leaving out the ones that
//! are only a symbol.
//!
//! A lexer's operator table holds `'~'` and a parser's escape table `'\\'`.
//! Read as paths they are the home directory and a drive's root, and a
//! program that imports such a module was held for them. A symbol names a
//! place only when a call that opens or expands a path is given it.

use super::super::docstrings;
use super::paths::{literal_reaches, path_call_before, root_alone};
use super::{joins, literals};

/// Whether a string literal in `code`, alone or joined to the ones beside
/// it, names a place outside the workspace. A literal whose value the scan
/// cannot resolve counts, as does any reading of a formatted string that
/// reaches outside. Docstrings are skipped as `super::names_outside_path`
/// skips them.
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
            |literal| {
                literal
                    .value
                    .as_deref()
                    .is_some_and(|value| !literal_reaches(&docstrings::without_markup(value)))
            },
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
                literal_reaches(value)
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
        if chain.len() > 1 && !symbol(joined) && literal_reaches(joined) {
            return true;
        }
        index = last + 1;
    }
    false
}

/// A string that is only `~`, `/` or a run of backslashes.
fn symbol(value: &str) -> bool {
    value == "~" || root_alone(value)
}

/// Whether the text before a literal ends in a call that opens the path it is
/// given or expands `~` in it.
fn opened(before: &str) -> bool {
    path_call_before(before)
        || before
            .strip_suffix('(')
            .is_some_and(|call| call.trim_end().ends_with("expanduser"))
}

#[cfg(test)]
#[path = "host_reach_places_tests.rs"]
mod tests;
