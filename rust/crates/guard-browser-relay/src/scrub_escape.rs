//! Reads text that is itself JSON, with every escape a writer may choose (BPN-T074).
//!
//! A protocol message is parsed once, but a string in it may hold JSON of its own: a response
//! body, a script's `JSON.stringify`. There `/` may be written `\/` and any letter `\u0073`, so
//! the value is looked for in the unescaped text and the original characters are replaced. An
//! address may percent-escape any character too, in either case, and is read the same way.

use std::ops::Range;

use zeroize::Zeroizing;

/// JSON held in JSON held in a string: as deep as an answer is unescaped.
const DEPTH: usize = 3;

/// Text without its escapes, and where each of its bytes began in the original.
struct Plain {
    text: Zeroizing<String>,
    /// One entry per byte of `text`, and one more for its end.
    from: Vec<usize>,
}

/// The parts of `text` that spell a match of `find` once unescaped, in order, or `None` when none
/// do. `find` gets the unescaped text and gives the ranges it matched. JSON escapes and percent
/// escapes are read apart, in every order, so a value that itself looks escaped is still found.
pub(crate) fn escaped_ranges(
    text: &str,
    find: &dyn Fn(&str) -> Vec<Range<usize>>,
) -> Option<Vec<Range<usize>>> {
    let mut found = Vec::new();
    search(text, None, DEPTH, find, &mut found);
    (!found.is_empty()).then(|| apart(found))
}

/// `ranges` in order, with overlapping ones joined.
pub(crate) fn apart(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.sort_by_key(|range| range.start);
    let mut apart: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match apart.last_mut() {
            Some(last) if range.start < last.end => last.end = last.end.max(range.end),
            _ => apart.push(range),
        }
    }
    apart
}

/// Whether `text` percent-escapes a letter or a digit. Writers leave those as they are, so few
/// messages do, and one that does may hide any word.
pub(crate) fn percent_hides_a_word(text: &str) -> bool {
    text.match_indices('%')
        .any(|(at, _)| byte(&text[at..]).is_some_and(|byte| byte.is_ascii_alphanumeric()))
}

/// Adds what `find` matches in `text` without one kind of escape, and in what that leaves.
fn search(
    text: &str,
    outer: Option<&[usize]>,
    depth: usize,
    find: &dyn Fn(&str) -> Vec<Range<usize>>,
    found: &mut Vec<Range<usize>>,
) {
    for (mark, read) in [('\\', escape as Read), ('%', percent as Read)] {
        let Some(plain) = unescape(text, outer, mark, read) else {
            continue;
        };
        found.extend(
            find(&plain.text)
                .into_iter()
                .map(|range| plain.from[range.start]..plain.from[range.end]),
        );
        if depth > 1 {
            search(&plain.text, Some(&plain.from), depth - 1, find, found);
        }
    }
}

/// Reads the escape a text starts with: its character and its length.
type Read = fn(&str) -> Option<(char, usize)>;

/// `text` with the escapes that start with `mark` resolved; `None` when it has none.
fn unescape(text: &str, outer: Option<&[usize]>, mark: char, read: Read) -> Option<Plain> {
    if !text.contains(mark) {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    let mut from = Vec::with_capacity(text.len() + 1);
    let origin = |at: usize| outer.map_or(at, |outer| outer[at]);
    let mut at = 0;
    let mut resolved = false;
    while let Some(first) = text[at..].chars().next() {
        let escaped = (first == mark).then(|| read(&text[at..])).flatten();
        resolved |= escaped.is_some();
        let (character, width) = escaped.unwrap_or((first, first.len_utf8()));
        out.push(character);
        from.resize(out.len(), origin(at));
        at += width;
    }
    from.push(origin(text.len()));
    resolved.then_some(Plain { text: out, from })
}

/// The character the `%XX` escapes at the start of `text` stand for, one for each of its bytes in
/// UTF-8, and their length. Either case of a digit is read.
fn percent(text: &str) -> Option<(char, usize)> {
    let mut bytes = Vec::with_capacity(4);
    while bytes.len() < 4 {
        bytes.push(byte(text.get(bytes.len() * 3..)?)?);
        if let Ok(known) = std::str::from_utf8(&bytes) {
            return Some((known.chars().next()?, bytes.len() * 3));
        }
    }
    None
}

/// The byte written by the `%XX` at the start of `text`.
fn byte(text: &str) -> Option<u8> {
    let digits = text.get(..3)?.strip_prefix('%')?;
    digits
        .bytes()
        .all(|digit| digit.is_ascii_hexdigit())
        .then(|| u8::from_str_radix(digits, 16).ok())?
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
