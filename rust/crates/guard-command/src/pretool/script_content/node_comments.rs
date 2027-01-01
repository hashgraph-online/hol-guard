//! Where the comments of a JavaScript or TypeScript source stand.
//!
//! A comment is left out before the program is read, so text that only looks
//! like one, as in `const mark = ' // '; start();`, would hide the code after
//! it. Only a comment this scan is sure of is reported.

use std::ops::Range;

/// The comments of `source`, in order. Where the scan cannot tell a division
/// from a regular expression that matters, or a string is left open, it stops:
/// what follows stays in the text. It stops where markup may begin too, whose
/// text follows other rules, and reports none at all once it has read a tag's
/// end.
pub(super) fn ranges(source: &str) -> Vec<Range<usize>> {
    let bytes = source.as_bytes();
    let mut found = Vec::new();
    // The open braces of each template's `${`, innermost last.
    let mut templates: Vec<usize> = Vec::new();
    // The last byte that is no space and no comment.
    let mut before: Option<usize> = None;
    let last_tag = last_tag_end(source);
    // Node leaves out a first line that names an interpreter.
    let mut at = if source.trim_start_matches('\u{feff}').starts_with("#!") {
        line_end(source, 0)
    } else {
        0
    };
    while at < bytes.len() {
        let rest = &source.as_bytes()[at..];
        let end = match bytes[at] {
            _ if rest.starts_with(b"</") || rest.starts_with(b"/>") => return Vec::new(),
            // The older comment forms of a script that is no module.
            _ if rest.starts_with(b"<!--") || rest.starts_with(b"-->") => return found,
            b'/' if rest.starts_with(b"//") => {
                let end = line_end(source, at);
                if markup(&bytes[at..end]) {
                    return Vec::new();
                }
                found.push(at..end);
                at = end;
                continue;
            }
            b'/' if rest.starts_with(b"/*") => {
                let Some(length) = source[at + 2..].find("*/") else {
                    return found;
                };
                let end = at + length + 4;
                if markup(&bytes[at..end]) {
                    return Vec::new();
                }
                found.push(at..end);
                at = end;
                continue;
            }
            // Inside markup a quote or `/*` is text, so nothing after the first
            // tag can be read by these rules.
            b'<' if last_tag.is_some_and(|end| end > at)
                && !divides(source, &found, before, at) =>
            {
                return found;
            }
            b'/' => match slash(source, &found, before, at) {
                Some(end) => end,
                None => return found,
            },
            quote @ (b'"' | b'\'') => match string_end(bytes, at + 1, quote) {
                Some(end) => end,
                None => return found,
            },
            b'`' => match template_end(bytes, at + 1) {
                Some((end, true)) => {
                    templates.push(0);
                    end
                }
                Some((end, false)) => end,
                None => return found,
            },
            b'{' => {
                if let Some(open) = templates.last_mut() {
                    *open += 1;
                }
                at + 1
            }
            b'}' => match templates.last_mut() {
                Some(0) => match template_end(bytes, at + 1) {
                    Some((end, true)) => end,
                    Some((end, false)) => {
                        templates.pop();
                        end
                    }
                    None => return found,
                },
                Some(open) => {
                    *open -= 1;
                    at + 1
                }
                None => at + 1,
            },
            _ => at + 1,
        };
        if !space(bytes[end - 1]) {
            before = Some(end - 1);
        }
        at = end;
    }
    found
}

fn markup(comment: &[u8]) -> bool {
    comment.windows(2).any(|pair| matches!(pair, b"</" | b"/>"))
}

/// Where the last text stands that could end a tag, as in `</b>` or `<b />`,
/// with any space or comment inside it. A string may hold it as well.
fn last_tag_end(source: &str) -> Option<usize> {
    let space = |letter: char| letter.is_whitespace() || letter == '\u{feff}';
    source
        .rmatch_indices(['<', '>'])
        .find(|&(at, sign)| {
            if sign == "<" {
                return source[at + 1..].trim_start_matches(space).starts_with('/');
            }
            let text = source[..at].trim_end_matches(space);
            // A line comment may stand between the two, on the line before.
            text.ends_with('/')
                || source[text.len()..at].contains(['\n', '\r', '\u{2028}', '\u{2029}'])
        })
        .map(|(at, _)| at + 1)
}

/// Whether what stands before the sign at `at` is surely a value on the same
/// line, so the sign compares it or gives it types.
fn divides(source: &str, comments: &[Range<usize>], before: Option<usize>, at: usize) -> bool {
    before.is_some_and(|last| {
        !source[last + 1..at].contains(['\n', '\r', '\u{2028}', '\u{2029}'])
            && matches!(place(source, comments, before), Place::Value)
    })
}

/// Where the line that holds `at` ends, by the rules of the language.
fn line_end(source: &str, at: usize) -> usize {
    source[at..]
        .find(['\n', '\r', '\u{2028}', '\u{2029}'])
        .map_or(source.len(), |length| at + length)
}

/// The end of the string whose text begins at `at`; `None` when its line ends
/// first.
fn string_end(bytes: &[u8], mut at: usize, quote: u8) -> Option<usize> {
    loop {
        match *bytes.get(at)? {
            b'\\' => at += 2,
            b'\n' | b'\r' => return None,
            byte if byte == quote => return Some(at + 1),
            _ => at += 1,
        }
    }
}

/// The end of the template text that begins at `at`, and whether a `${` ends
/// it.
fn template_end(bytes: &[u8], mut at: usize) -> Option<(usize, bool)> {
    loop {
        match *bytes.get(at)? {
            b'\\' => at += 2,
            b'`' => return Some((at + 1, false)),
            b'$' if bytes.get(at + 1) == Some(&b'{') => return Some((at + 2, true)),
            _ => at += 1,
        }
    }
}

/// The end of what the `/` at `at` begins: itself for a division, or the
/// regular expression. `None` when it could be either and the line goes on to
/// close one.
fn slash(
    source: &str,
    comments: &[Range<usize>],
    before: Option<usize>,
    at: usize,
) -> Option<usize> {
    // A line may end a statement, as in `break` or `var found`, so a `/` that
    // begins the next one need not divide what stands before it.
    let ended = before
        .is_some_and(|last| source[last + 1..at].contains(['\n', '\r', '\u{2028}', '\u{2029}']));
    match place(source, comments, before) {
        Place::Value if ended => either(source, at),
        Place::Value => Some(at + 1),
        Place::Start => expression_end(source.as_bytes(), at + 1),
        Place::Either => either(source, at),
    }
}

/// The `/` at `at` alone, where nothing on its line could close a regular
/// expression.
fn either(source: &str, at: usize) -> Option<usize> {
    (!source[at + 1..line_end(source, at)].contains('/')).then_some(at + 1)
}

/// What the text before a `/` ends.
enum Place {
    /// A value, so the `/` divides it.
    Value,
    /// Nothing that can be divided, so the `/` begins a regular expression.
    Start,
    Either,
}

/// Words that are never a value, unless they name a member.
const KEYWORDS: [&str; 15] = [
    "return",
    "typeof",
    "case",
    "in",
    "delete",
    "void",
    "throw",
    "else",
    "do",
    "instanceof",
    "default",
    "break",
    "continue",
    "debugger",
    "extends",
];
/// Words that are a value in one program and not in another.
const UNCLEAR: [&str; 4] = ["of", "yield", "await", "new"];

/// Whether the language reads `byte` as a space. The vertical tab is one too,
/// which Rust's own ASCII rule leaves out.
fn space(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == b'\x0b'
}

/// The last byte of `source` before `end` that is no space and no comment.
fn earlier(source: &str, comments: &[Range<usize>], mut end: usize) -> Option<usize> {
    loop {
        let last = source.as_bytes()[..end]
            .iter()
            .rposition(|&byte| !space(byte))?;
        let next = comments.partition_point(|comment| comment.end <= last);
        match comments.get(next) {
            Some(comment) if comment.start <= last => end = comment.start,
            _ => return Some(last),
        }
    }
}

fn place(source: &str, comments: &[Range<usize>], last: Option<usize>) -> Place {
    let bytes = source.as_bytes();
    let Some(last) = last else {
        return Place::Start;
    };
    let word = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$');
    match bytes[last] {
        b']' | b'"' | b'\'' | b'`' => Place::Value,
        // The end of a condition or of a block, `x++`, or another expression.
        // `1.` is a number and `...` is not; TypeScript ends `make<Item>` so.
        b')' | b'}' | b'+' | b'-' | b'/' | b'.' | 128.. => Place::Either,
        b'>' if last == 0 || bytes[last - 1] != b'=' => Place::Either,
        // TypeScript writes `value!` for one that is there.
        b'!' => {
            let mut marked = earlier(source, comments, last);
            while let Some(mark) = marked.filter(|&mark| bytes[mark] == b'!') {
                marked = earlier(source, comments, mark);
            }
            match place(source, comments, marked) {
                Place::Start => Place::Start,
                _ => Place::Either,
            }
        }
        byte if word(byte) => {
            let start = bytes[..last]
                .iter()
                .rposition(|&byte| !word(byte))
                .map_or(0, |place| place + 1);
            let name = &source[start..=last];
            let part = earlier(source, comments, start)
                .is_some_and(|place| matches!(bytes[place], b'.' | b'#' | 128..));
            if !KEYWORDS.contains(&name) && !UNCLEAR.contains(&name) {
                Place::Value
            } else if part || UNCLEAR.contains(&name) {
                Place::Either
            } else {
                Place::Start
            }
        }
        _ => Place::Start,
    }
}

fn expression_end(bytes: &[u8], mut at: usize) -> Option<usize> {
    let mut class = false;
    loop {
        match *bytes.get(at)? {
            b'\\' => at += 1,
            b'\n' | b'\r' => return None,
            // One set inside another ends elsewhere under the `v` flag.
            b'[' if class => return None,
            b'[' => class = true,
            b']' => class = false,
            b'/' if !class => return Some(at + 1),
            _ => {}
        }
        at += 1;
    }
}

#[cfg(test)]
#[path = "node_comments_tests.rs"]
mod tests;
