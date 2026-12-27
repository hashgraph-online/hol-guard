//! The names `while read -r a b; do …; done` binds inside its body.
//!
//! The body runs only after `read` has set each name to a part of one input
//! line, the way a `for` body runs only with its variable set. After `done`
//! the names hold whatever the last, failed read left, so the binding ends
//! there.

use super::expansion::loop_close;

/// Each name the `read` that opens a loop sets, with the byte range of
/// `literal` that sees it. `words` are the words of the loop's header and
/// `rest` the pieces after it.
pub(super) fn bound<'text>(
    words: &[&'text str],
    literal: &'text str,
    rest: &[&'text str],
) -> Vec<(&'text str, usize, usize)> {
    let offset = |word: &str| word.as_ptr() as usize - literal.as_ptr() as usize;
    // `a.txt | while read …` and `done; while read …` start the same way.
    let Some(header) = words.strip_prefix(&["while"]) else {
        return Vec::new();
    };
    let header = match header {
        // A quoted blank leaves its closing quote as a word of its own.
        [separator, quote, rest @ ..]
            if separator.starts_with("IFS=") && matches!(*quote, "'" | "\"") =>
        {
            rest
        }
        [separator, rest @ ..] if separator.starts_with("IFS=") => rest,
        _ => header,
    };
    let Some(names) = header.strip_prefix(&["read"]) else {
        return Vec::new();
    };
    let names = names.strip_prefix(&["-r"]).unwrap_or(names);
    // Only the header itself may stand between `while` and `do`: in
    // `while read a; true; do` the last command decides.
    let opens = rest
        .first()
        .is_some_and(|piece| piece.split_whitespace().next() == Some("do"));
    let named = |name: &&str| {
        name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if !opens || !names.iter().all(named) {
        return Vec::new();
    }
    let Some(close) = loop_close(rest) else {
        return Vec::new();
    };
    names
        .iter()
        .map(|name| (*name, offset(name), offset(close)))
        .collect()
}
