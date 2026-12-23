//! Python comments, found by reading a whole source the way Python does.
//!
//! A scan of one line at a time cannot tell where a triple-quoted string
//! ends, so a file with one docstring kept all of its comments, and a note
//! such as `# like "/etc/hosts"` was read as a path the program opens.
//!
//! Only text that every Python version takes for a comment is removed. Since
//! Python 3.12 a field of a formatted string may hold quotes and comments of
//! its own, which earlier versions read otherwise. From the first string
//! whose end depends on that, or that never ends, the source is kept as is
//! and reported as unsettled, so that no line of it is read by its own quotes.
//! A comment that holds a triple quote stays too, so that code written after
//! one is still read, as it was before comments were left out.

use std::borrow::Cow;

use super::python_path_entries::prose::{closes, other_encoding, plain_end, prefix_before};

/// A source without the comments every Python version agrees on.
pub(super) struct Uncommented<'a> {
    pub(super) code: Cow<'a, str>,
    /// Whether the end of every string is known. When it is not, `code` may
    /// still hold comments, and a quote on a line may close a string opened on
    /// an earlier one.
    pub(super) settled: bool,
}

/// `source`, whose lines end in `\n`, without the text of its comments.
pub(super) fn without(source: &str) -> Uncommented<'_> {
    // Versions disagree on what follows a NUL.
    if source.contains('\0') || other_encoding(source) {
        return Uncommented {
            code: Cow::Borrowed(source),
            settled: false,
        };
    }
    let bytes = source.as_bytes();
    let mut code = String::with_capacity(source.len());
    let (mut kept, mut at, mut settled) = (0, 0, true);
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'#' => {
                let end = source[at..].find('\n').map_or(source.len(), |end| at + end);
                let comment = &source[at..end];
                if !comment.contains("\"\"\"") && !comment.contains("'''") {
                    code.push_str(&source[kept..at]);
                    kept = end;
                }
                at = end;
            }
            b'"' | b'\'' => match string_end(bytes, at) {
                Some(end) => at = end,
                None => {
                    settled = false;
                    break;
                }
            },
            _ => at += 1,
        }
    }
    code.push_str(&source[kept..]);
    Uncommented {
        code: Cow::Owned(code),
        settled,
    }
}

/// The index just past the string opened at `start`.
fn string_end(bytes: &[u8], start: usize) -> Option<usize> {
    let quotes = if closes(bytes, start, bytes[start], 3) {
        3
    } else {
        1
    };
    if prefix_before(&bytes[..start])
        .iter()
        .any(|byte| b"fFtT".contains(byte))
    {
        formatted_end(bytes, start, quotes)
    } else {
        plain_end(bytes, start, quotes)
    }
}

/// The index just past the formatted string opened at `start`, or `None` when
/// Python versions may disagree on it.
fn formatted_end(bytes: &[u8], start: usize, quotes: usize) -> Option<usize> {
    let quote = bytes[start];
    let mut at = start + quotes;
    loop {
        let byte = *bytes.get(at)?;
        let next = bytes.get(at + 1).copied();
        at = match byte {
            // `\{` still opens a field.
            b'\\' if !matches!(next, Some(b'{' | b'}')) => at + 2,
            b'\\' => at + 1,
            _ if closes(bytes, at, quote, quotes) => return Some(at + quotes),
            b'\n' if quotes == 1 => return None,
            b'{' | b'}' if next == Some(byte) => at + 2,
            b'{' => field_end(bytes, at + 1, quote, quotes)?,
            b'}' => return None,
            _ => at + 1,
        };
    }
}

/// The index just past the replacement field whose text starts at `at`, in a
/// string opened with `quotes` times `outer`. `None` for a field that holds
/// that quote, an escape, a comment or a string other than a plain short one,
/// and for a format with a quote in it.
fn field_end(bytes: &[u8], mut at: usize, outer: u8, quotes: usize) -> Option<usize> {
    let (mut braces, mut brackets, mut format) = (1usize, 0isize, false);
    while braces > 0 {
        let byte = *bytes.get(at)?;
        match byte {
            b'\\' => return None,
            b'\n' if quotes == 1 => return None,
            // `{x:#x}`: past the colon a `#` is a format, not a comment.
            b'#' if !format || braces > 1 => return None,
            b'"' | b'\'' if format || byte == outer => return None,
            b'"' | b'\'' => {
                at = nested_end(bytes, at, outer)?;
                continue;
            }
            b'(' | b'[' => brackets += 1,
            b')' | b']' => brackets -= 1,
            b'{' => braces += 1,
            b'}' => braces -= 1,
            b':' if braces == 1 && brackets == 0 => format = true,
            _ => {}
        }
        at += 1;
    }
    Some(at)
}

/// The index just past a one-line string inside a field, without an escape,
/// the quote of the string around it or a field of its own.
fn nested_end(bytes: &[u8], start: usize, outer: u8) -> Option<usize> {
    let quote = bytes[start];
    let formatted = prefix_before(&bytes[..start])
        .iter()
        .any(|byte| b"fFtT".contains(byte));
    if closes(bytes, start, quote, 3) {
        return None;
    }
    let body = &bytes[start + 1..];
    let length = body.iter().position(|&byte| byte == quote)?;
    let clear = body[..length].iter().all(|&byte| {
        byte != outer && !matches!(byte, b'\\' | b'\n') && !(formatted && byte == b'{')
    });
    clear.then_some(start + length + 2)
}

#[cfg(test)]
#[path = "python_comments_tests.rs"]
mod tests;
