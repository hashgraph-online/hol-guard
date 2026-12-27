//! A double-quoted loop word holding an apostrophe, as in
//! `for m in "it's" "plain"; do rg -l -F "$m" src; done`.
//!
//! The loop hands its body the word as one field however the body quotes the
//! reference: the word holds no blank and no pattern character, and an
//! apostrophe a variable expands to is text, never a quote. The written-out
//! text has to say the same, so each reference is spelled where it stands:
//!
//! - inside a double-quoted run of the body's own, the word goes in as it is,
//!   since an apostrophe there is an ordinary character;
//! - anywhere else, bare or inside a `$( … )` the body opens outside double
//!   quotes, the word goes in with double quotes of its own, so
//!   `rg -l -F $m src` and `$(rg -l -F "$m" src)` both become
//!   `rg -l -F "it's" src`.
//!
//! A body the reader could misquote keeps its review: a backslash, a
//! backtick, an ANSI-C `$'…'` string, or a double-quoted run that opens a
//! substitution, inside which the shell starts a new quoting context the
//! scanners after this one do not follow.

use super::body::MARKER;

/// A quoted header word that is plain apart from its apostrophes.
pub(super) fn apostrophe_value(value: &str) -> bool {
    value.contains('\'') && super::safe_value(&value.replace('\'', "_"))
}

/// `item` with every reference spelled as `word` (see the module doc), or
/// `None` when the body holds quoting this reader does not follow.
pub(super) fn spell(item: &str, word: &str) -> Option<String> {
    if item.contains(['\\', '`']) {
        return None;
    }
    let mut out = String::with_capacity(item.len() + 2 * word.len());
    let mut single = false;
    // Whether a double-quoted run is open.
    let mut double = false;
    let mut previous = ' ';
    for current in item.chars() {
        match current {
            MARKER if single => return None,
            '\'' if single => single = false,
            _ if single => {}
            MARKER if double => {
                out.push_str(word);
                previous = current;
                continue;
            }
            MARKER => {
                out.push('"');
                out.push_str(word);
                out.push('"');
                previous = current;
                continue;
            }
            '(' if double && previous == '$' => return None,
            '"' => double = !double,
            '\'' if !double && previous == '$' => return None,
            '\'' if !double => single = true,
            _ => {}
        }
        out.push(current);
        previous = current;
    }
    (!single && !double).then_some(out)
}

#[cfg(test)]
#[path = "for_loop_unroll_apostrophe_tests.rs"]
mod tests;
