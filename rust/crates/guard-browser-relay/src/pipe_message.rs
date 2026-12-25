//! The routing members of one browser message, read without decoding the message.
//!
//! The browser's text is passed on as it wrote it. A page title or script result can hold half of
//! a surrogate pair, which a full decode refuses, and a screenshot is not worth decoding to learn
//! which connection it belongs to. Only text from the browser is read here: it writes each member
//! once and never escapes a member's name.

use std::ops::Range;

/// One member of an object: its name and its value, both as written.
struct Member {
    name: Range<usize>,
    value: Range<usize>,
}

/// The members of one JSON object.
pub(crate) struct Members<'a> {
    text: &'a [u8],
    members: Vec<Member>,
}

impl<'a> Members<'a> {
    /// Reads `text`, one object. `None` when it is anything else.
    pub(crate) fn read(text: &'a [u8]) -> Option<Self> {
        let mut at = expect(text, space(text, 0), b'{')?;
        let mut members = Vec::new();
        at = space(text, at);
        if text.get(at) == Some(&b'}') {
            return Some(Self { text, members });
        }
        loop {
            let start = space(text, at);
            let end = string(text, start)?;
            let name = start + 1..end - 1;
            let start = space(text, expect(text, space(text, end), b':')?);
            let end = value(text, start)?;
            members.push(Member {
                name,
                value: start..end,
            });
            at = space(text, end);
            match text.get(at)? {
                b',' => at += 1,
                b'}' => return Some(Self { text, members }),
                _ => return None,
            }
        }
    }

    /// The value written for `name`.
    pub(crate) fn value(&self, name: &str) -> Option<&'a [u8]> {
        self.members
            .iter()
            .find(|member| &self.text[member.name.clone()] == name.as_bytes())
            .map(|member| &self.text[member.value.clone()])
    }

    /// The contents of the string written for `name`. `None` when it holds an escape, which no
    /// session id, target id or method name does.
    pub(crate) fn string(&self, name: &str) -> Option<&'a str> {
        let inner = self.value(name)?.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
        if inner.contains(&b'\\') {
            return None;
        }
        std::str::from_utf8(inner).ok()
    }

    /// The object again, with the value of `id` replaced and `sessionId` left out when asked.
    pub(crate) fn rewritten(&self, id: Option<&str>, without_session: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.text.len() + 16);
        out.push(b'{');
        for member in &self.members {
            let name = &self.text[member.name.clone()];
            if without_session && name == b"sessionId" {
                continue;
            }
            if out.len() > 1 {
                out.push(b',');
            }
            out.push(b'"');
            out.extend_from_slice(name);
            out.extend_from_slice(b"\":");
            match id {
                Some(id) if name == b"id" => out.extend_from_slice(id.as_bytes()),
                _ => out.extend_from_slice(&self.text[member.value.clone()]),
            }
        }
        out.push(b'}');
        out
    }
}

fn space(text: &[u8], mut at: usize) -> usize {
    while text.get(at).is_some_and(u8::is_ascii_whitespace) {
        at += 1;
    }
    at
}

fn expect(text: &[u8], at: usize, byte: u8) -> Option<usize> {
    (text.get(at) == Some(&byte)).then_some(at + 1)
}

/// The end of the string that starts at `at`.
fn string(text: &[u8], at: usize) -> Option<usize> {
    let mut at = expect(text, at, b'"')?;
    loop {
        match text.get(at)? {
            b'\\' => at += 2,
            b'"' => return Some(at + 1),
            _ => at += 1,
        }
    }
}

/// The end of the value that starts at `at`.
fn value(text: &[u8], at: usize) -> Option<usize> {
    match text.get(at)? {
        b'"' => string(text, at),
        b'{' | b'[' => {
            let (mut at, mut depth) = (at, 0_usize);
            loop {
                match text.get(at)? {
                    b'"' => {
                        at = string(text, at)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => depth -= 1,
                    _ => {}
                }
                at += 1;
                if depth == 0 {
                    return Some(at);
                }
            }
        }
        _ => {
            let length = text[at..].iter().position(|byte| {
                matches!(byte, b',' | b'}' | b']') || byte.is_ascii_whitespace()
            })?;
            (length > 0).then_some(at + length)
        }
    }
}

#[cfg(test)]
#[path = "pipe_message_tests.rs"]
mod tests;
