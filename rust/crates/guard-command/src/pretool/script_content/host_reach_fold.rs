//! Python source folded to ASCII for the host-reach screens.
//!
//! The screens' patterns use Unicode word boundaries (`\b`). The regex
//! engine's fast automaton cannot answer those once it meets a byte past
//! ASCII and falls back to a much slower search, so a single `ï` in a large
//! module's docstring made every screen of that module several times
//! slower. Folding replaces each character past ASCII with an ASCII one of
//! the same class, so the screens stay on the fast path:
//!
//! - a word character (`\w`: letters, marks, digits, connectors) becomes
//!   `0`, which no screen names literally;
//! - white space becomes a vertical tab, which is white space to `\s` but
//!   not the `[ \t]` or `\n` the screens spell out;
//! - anything else becomes `\x01`, which is neither.
//!
//! Every class the screens use (`\w`, `\W`, `\s`, `\b`, `[^.\w]`, `[ \t]`,
//! `[^\n;#]`, `^` and `$` at `\n`) answers the same on the folded text, one
//! character for one, so a screen matches the folded text exactly where it
//! matches the original. Equal names stay equal, so comparing captured
//! names (an alias against its use, a receiver against `os`) is unchanged,
//! except that two different names past ASCII may fold to the same one and
//! then compare equal: that only lets a screen find more. Byte offsets do
//! change, so folded text is only for screens that answer yes or no.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\A\w\z").unwrap());

/// `code` with every character past ASCII replaced by an ASCII character of
/// the same class; ASCII text is returned as it is.
pub(super) fn ascii(code: &str) -> Cow<'_, str> {
    if code.is_ascii() {
        return Cow::Borrowed(code);
    }
    let mut buffer = [0; 4];
    Cow::Owned(
        code.chars()
            .map(|character| {
                if character.is_ascii() {
                    character
                } else if WORD.is_match(character.encode_utf8(&mut buffer)) {
                    '0'
                } else if character.is_whitespace() {
                    '\x0b'
                } else {
                    '\x01'
                }
            })
            .collect(),
    )
}

#[cfg(test)]
#[path = "host_reach_fold_tests.rs"]
mod tests;
