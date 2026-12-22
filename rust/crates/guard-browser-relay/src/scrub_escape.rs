//! Reads text that is itself JSON, with every escape a writer may choose (BPN-T074).
//!
//! A protocol message is parsed once, but a string in it may hold JSON of its own: a response
//! body, a script's `JSON.stringify`. There `/` may be written `\/` and any letter `\u0073`, so
//! the value is looked for in the unescaped text and the original characters are replaced.

use std::ops::Range;

use zeroize::Zeroizing;

/// JSON held in JSON held in a string: as deep as an answer is unescaped.
pub(crate) const DEPTH: usize = 3;

/// Text without its escapes, and where each of its bytes began in the original.
struct Plain {
    text: Zeroizing<String>,
    /// One entry per byte of `text`, and one more for its end.
    from: Vec<usize>,
}

/// The parts of `text` that spell a match of `find` once unescaped, or `None` when none do.
/// `find` gets the unescaped text and gives the ranges it matched.
pub(crate) fn escaped_ranges(
    text: &str,
    find: &dyn Fn(&str) -> Vec<Range<usize>>,
) -> Option<Vec<Range<usize>>> {
    let mut plain = unescape(text, None)?;
    for depth in 1..=DEPTH {
        let found = find(&plain.text);
        if !found.is_empty() {
            return Some(
                found
                    .into_iter()
                    .map(|range| plain.from[range.start]..plain.from[range.end])
                    .collect(),
            );
        }
        if depth < DEPTH {
            plain = unescape(&plain.text, Some(&plain.from))?;
        }
    }
    None
}

/// `text` with its escapes resolved; `None` when it has none.
fn unescape(text: &str, outer: Option<&[usize]>) -> Option<Plain> {
    if !text.contains('\\') {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    let mut from = Vec::with_capacity(text.len() + 1);
    let origin = |at: usize| outer.map_or(at, |outer| outer[at]);
    let mut at = 0;
    while let Some(first) = text[at..].chars().next() {
        let (character, width) = match first {
            '\\' => escape(&text[at..]).unwrap_or(('\\', 1)),
            other => (other, other.len_utf8()),
        };
        out.push(character);
        from.resize(out.len(), origin(at));
        at += width;
    }
    from.push(origin(text.len()));
    Some(Plain { text: out, from })
}

/// The character the escape at the start of `text` stands for, and the escape's length.
fn escape(text: &str) -> Option<(char, usize)> {
    let character = match text.as_bytes().get(1)? {
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => {
            let high = unit(text, 0)?;
            if let Some(character) = char::from_u32(high) {
                return Some((character, 6));
            }
            let pair = [
                u16::try_from(high).ok()?,
                u16::try_from(unit(text, 6)?).ok()?,
            ];
            let character = char::decode_utf16(pair).next()?.ok()?;
            return Some((character, 12));
        }
        _ => return None,
    };
    Some((character, 2))
}

/// The number written by the `\uXXXX` at `at`.
fn unit(text: &str, at: usize) -> Option<u32> {
    let digits = text.get(at..at + 6)?.strip_prefix("\\u")?;
    digits
        .bytes()
        .all(|digit| digit.is_ascii_hexdigit())
        .then(|| u32::from_str_radix(digits, 16).ok())?
}
