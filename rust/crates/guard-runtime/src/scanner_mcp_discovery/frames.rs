//! Private bounded parsing of synthetic discovery frames. No execution or transport.
use super::server_capabilities;
use serde_json::{Map, Number, Value};

const MAX_OUTPUT: usize = 256 * 1024;
const MAX_MESSAGES: usize = 48;
// Fixed native ceiling; byte and message budgets apply independently.
const MAX_DEPTH: usize = 10_000;
pub use super::container_parse::Failure as ParseFailure;
use super::container_parse::{self, Reader};

struct Parser<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }
    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }
    fn consume(&mut self, expected: u8) -> Result<(), ParseFailure> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(ParseFailure::Syntax)
        }
    }
    fn string(&mut self) -> Result<String, ParseFailure> {
        let start = self.pos;
        self.consume(b'"')?;
        loop {
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    let token = std::str::from_utf8(&self.data[start..self.pos])
                        .map_err(|_| ParseFailure::Syntax)?;
                    return match guard_runtime_pyjson::parse_escaping_lone_surrogates(token) {
                        Ok(guard_runtime_pyjson::PyVal::Str(value)) => Ok(value),
                        _ => Err(ParseFailure::Syntax),
                    };
                }
                Some(b'\\') => {
                    self.pos += 1;
                    if self.peek().is_none() {
                        return Err(ParseFailure::Syntax);
                    }
                    self.pos += 1;
                }
                Some(_) => self.pos += 1,
                None => return Err(ParseFailure::Syntax),
            }
        }
    }
    fn literal(&mut self, literal: &[u8], value: Value) -> Result<Value, ParseFailure> {
        if self.data[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(ParseFailure::Syntax)
        }
    }
    fn digits(&mut self) -> usize {
        let start = self.pos;
        while self.peek().is_some_and(|v| v.is_ascii_digit()) {
            self.pos += 1;
        }
        self.pos - start
    }
    fn number(&mut self) -> Result<Value, ParseFailure> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let whole = self.pos;
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(ParseFailure::Syntax),
        }
        let integers = self.pos - whole;
        let mut fractional = false;
        if self.peek() == Some(b'.') {
            let mark = self.pos;
            self.pos += 1;
            if self.digits() == 0 {
                self.pos = mark;
            } else {
                fractional = true;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            let mark = self.pos;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                self.pos = mark;
            } else {
                fractional = true;
            }
        }
        let token =
            std::str::from_utf8(&self.data[start..self.pos]).map_err(|_| ParseFailure::Syntax)?;
        if fractional {
            if !token.parse::<f64>().is_ok_and(f64::is_finite) {
                return Err(ParseFailure::Contract);
            }
            // Match CPython Decimal's exponent range without exponent expansion.
            if token.split_once(['e', 'E']).is_some_and(|(_, exp)| {
                exp.parse::<i64>().map_or(true, |n| {
                    !(-1_999_999_999_999_999_997..=999_999_999_999_999_999).contains(&n)
                })
            }) {
                return Err(ParseFailure::Contract);
            }
        } else if integers > 4300 {
            return Err(ParseFailure::Contract);
        }
        let num: Number = serde_json::from_str(token).map_err(|_| ParseFailure::Syntax)?;
        Ok(Value::Number(num))
    }
    fn value(&mut self, _depth: usize) -> Result<Value, ParseFailure> {
        container_parse::value(self, MAX_DEPTH)
    }
}
impl Reader for Parser<'_> {
    type Value = Value;
    fn peek(&self) -> Option<u8> {
        Parser::peek(self)
    }
    fn consume(&mut self, expected: u8) -> Result<(), ParseFailure> {
        Parser::consume(self, expected)
    }
    fn whitespace(&mut self) {
        Parser::whitespace(self)
    }
    fn key(&mut self) -> Result<String, ParseFailure> {
        self.string()
    }
    fn object(entries: Vec<(String, Value)>) -> Value {
        Value::Object(entries.into_iter().collect::<Map<_, _>>())
    }
    fn array(entries: Vec<Value>) -> Value {
        Value::Array(entries)
    }
    fn scalar(&mut self) -> Result<Value, ParseFailure> {
        match self.peek() {
            Some(b'"') => self.string().map(Value::String),
            Some(b't') => self.literal(b"true", Value::Bool(true)),
            Some(b'f') => self.literal(b"false", Value::Bool(false)),
            Some(b'n') => self.literal(b"null", Value::Null),
            Some(b'N' | b'I') | Some(b'-')
                if [b"NaN".as_slice(), b"Infinity", b"-Infinity"]
                    .iter()
                    .any(|s| self.data[self.pos..].starts_with(s)) =>
            {
                Err(ParseFailure::Contract)
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(ParseFailure::Syntax),
        }
    }
}

/// Parse an exact local JSON value held in a bounded state field, including
/// deep frontmatter accepted by the same scanner frame parser.
pub(super) fn parse_json_value(raw: &str) -> Option<Value> {
    if raw.len() > 2 * 1024 * 1024 {
        return None;
    }
    let mut p = Parser {
        data: raw.as_bytes(),
        pos: 0,
    };
    p.whitespace();
    let value = p.value(0).ok()?;
    p.whitespace();
    (p.pos == p.data.len()).then_some(value)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|v| v == needle)
}
fn content_length(header: &[u8]) -> Option<usize> {
    if !header.is_ascii() {
        return None;
    }
    let text = std::str::from_utf8(header).ok()?;
    // The historical multiline pattern permits whitespace across a header line.
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line
            .get(..15)
            .is_some_and(|v| v.eq_ignore_ascii_case("content-length:"))
        {
            let suffix = &text[offset + 15..];
            let trimmed = suffix.trim_start_matches(|c: char| {
                c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
            });
            let length = trimmed.bytes().take_while(u8::is_ascii_digit).count();
            let digits = &trimmed[..length];
            let remainder = &trimmed[length..];
            let current_line = remainder.split('\n').next()?;
            if !digits.is_empty()
                && current_line
                    .chars()
                    .all(|c| c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}'))
            {
                return digits.parse().ok();
            }
        }
        offset += line.len();
    }
    None
}
pub fn integer(value: &Value) -> bool {
    value
        .as_number()
        .is_some_and(|n| !n.to_string().contains(['.', 'e', 'E']))
}
pub fn valid_legacy(result: &Value) -> bool {
    result.is_object()
        && result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .is_some_and(|p| super::summary::VERSIONS[1..].contains(&p))
        && result
            .get("capabilities")
            .is_some_and(|c| server_capabilities(c, false))
}
fn batch_member(message: &Value, session: bool) -> bool {
    let Some(map) = message.as_object() else {
        return false;
    };
    if let Some(method) = map.get("method") {
        let no_result = !map.contains_key("result") && !map.contains_key("error");
        let params = map.get("params").is_none_or(Value::is_object);
        if !map.contains_key("id") {
            return method.as_str().is_some_and(|s| {
                !s.trim_matches(|c: char| c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}'))
                    .is_empty()
            }) && no_result
                && params;
        }
        return session
            && method == "ping"
            && map.get("id").is_some_and(|v| integer(v) || v.is_string())
            && no_result
            && params;
    }
    if !map.get("id").is_some_and(integer) || map.contains_key("params") {
        return false;
    }
    match map.get("error") {
        None => map.get("result").is_some_and(Value::is_object),
        Some(e) => {
            !map.contains_key("result")
                && e.get("code").is_some_and(integer)
                && e.get("message").is_some_and(Value::is_string)
        }
    }
}
struct FrameIssue {
    class: ParseFailure,
    message: &'static str,
}
impl FrameIssue {
    fn syntax(message: &'static str) -> Self {
        Self {
            class: ParseFailure::Syntax,
            message,
        }
    }
    fn contract(message: &'static str) -> Self {
        Self {
            class: ParseFailure::Contract,
            message,
        }
    }
    fn parsing(class: ParseFailure, framed: bool) -> Self {
        match class {
            ParseFailure::Contract => Self::contract("Invalid MCP stdio JSON field or number"),
            ParseFailure::Syntax if framed => {
                Self::syntax("MCP stdio Content-Length frame is not valid JSON")
            }
            ParseFailure::Syntax => Self::syntax("MCP stdio output contains a non-JSON message"),
        }
    }
}
pub fn parse_frames(
    stdout: &[u8],
    session: bool,
    march_response: bool,
) -> Result<Vec<Value>, ParseFailure> {
    parse_frames_detailed(stdout, session, march_response).map_err(|issue| issue.class)
}
pub(crate) fn diagnostic(stdout: &[u8], session: bool) -> Option<&'static str> {
    parse_frames_detailed(stdout, session, false)
        .err()
        .map(|issue| issue.message)
}
#[cfg(test)]
pub(super) fn diagnostic_for_test(
    stdout: &[u8],
    session: bool,
    march: bool,
) -> Option<&'static str> {
    parse_frames_detailed(stdout, session, march)
        .err()
        .map(|issue| issue.message)
}
fn parse_frames_detailed(
    stdout: &[u8],
    session: bool,
    march_response: bool,
) -> Result<Vec<Value>, FrameIssue> {
    if stdout.len() > MAX_OUTPUT {
        return Err(FrameIssue::contract(
            "MCP stdio output exceeded the message budget",
        ));
    }
    std::str::from_utf8(stdout)
        .map_err(|_| FrameIssue::syntax("MCP stdio output is not valid UTF-8"))?;
    let mut p = Parser {
        data: stdout,
        pos: 0,
    };
    let mut messages = Vec::new();
    let mut batch_allowed = march_response;
    let mut work = p.data.len().saturating_mul(2).max(1);
    while p.pos < p.data.len() {
        work = work.checked_sub(1).ok_or(FrameIssue::syntax(
            "MCP stdio output exceeded the parser work budget",
        ))?;
        p.whitespace();
        if p.pos == p.data.len() {
            break;
        }
        let tail = &p.data[p.pos..];
        let mut frame = None;
        if tail.get(..15).is_some_and(|s| {
            s[..15.min(s.len())]
                .to_ascii_lowercase()
                .starts_with(b"content-length:")
        }) {
            let separator = [b"\r\n\r\n".as_slice(), b"\n\n"]
                .into_iter()
                .filter_map(|s| find(tail, s).map(|pos| (pos, s.len())))
                .min_by_key(|x| x.0);
            if let Some((end, sep)) = separator {
                let len = content_length(&tail[..end]).ok_or_else(|| {
                    FrameIssue::syntax(if tail[..end].is_ascii() {
                        "MCP stdio Content-Length header is invalid"
                    } else {
                        "MCP stdio Content-Length header is not ASCII"
                    })
                })?;
                let body_start = p.pos + end + sep;
                let body_end = body_start.checked_add(len).ok_or(FrameIssue::syntax(
                    "MCP stdio Content-Length frame is truncated",
                ))?;
                let body = p.data.get(body_start..body_end).ok_or(FrameIssue::syntax(
                    "MCP stdio Content-Length frame is truncated",
                ))?;
                let mut bounded = Parser { data: body, pos: 0 };
                bounded.whitespace();
                std::str::from_utf8(body).map_err(|_| {
                    FrameIssue::syntax("MCP stdio Content-Length frame is not valid UTF-8")
                })?;
                let value = bounded
                    .value(0)
                    .map_err(|err| FrameIssue::parsing(err, true))?;
                bounded.whitespace();
                if bounded.pos != body.len() {
                    return Err(FrameIssue::syntax(
                        "MCP stdio Content-Length frame is not valid JSON",
                    ));
                }
                p.pos = body_end;
                frame = Some(value);
            }
        }
        let value = match frame {
            Some(v) => v,
            None => {
                // Python raw_decode strips Unicode leading whitespace.
                let tail = std::str::from_utf8(&p.data[p.pos..])
                    .map_err(|_| FrameIssue::syntax("MCP stdio output is not valid UTF-8"))?;
                let trimmed = tail.trim_start_matches(|c: char| {
                    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
                });
                p.pos += tail.len() - trimmed.len();
                p.value(0).map_err(|err| FrameIssue::parsing(err, false))?
            }
        };
        if march_response && !messages.is_empty() {
            return Err(FrameIssue::contract("Expected one HTTP response body"));
        }
        let batched = value.is_array();
        let items = if let Value::Array(items) = value {
            if !batch_allowed || items.is_empty() {
                return Err(FrameIssue::contract("Unexpected MCP batch"));
            }
            items
        } else {
            vec![value]
        };
        if messages.len() + items.len() > MAX_MESSAGES {
            return Err(FrameIssue::contract(
                "MCP stdio output exceeded the message budget",
            ));
        }
        for item in items {
            if !item.is_object() || item.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(FrameIssue::contract(
                    "MCP stdio output contains an invalid JSON-RPC message",
                ));
            }
            if batched && !batch_member(&item, session) {
                return Err(FrameIssue::contract("Invalid MCP discovery batch member"));
            }
            if session
                && item.get("method").is_none()
                && item.get("id").is_some_and(|v| {
                    v.as_i64() == Some(1) || v.as_f64() == Some(1.0) || v == &Value::Bool(true)
                })
            {
                batch_allowed = item.get("id").is_some_and(integer)
                    && item.get("error").is_none()
                    && item
                        .get("result")
                        .is_some_and(|r| r["protocolVersion"] == "2025-03-26" && valid_legacy(r));
            }
            messages.push(item);
        }
    }
    Ok(messages)
}

#[cfg(test)]
#[path = "frame_tests.rs"]
mod tests;
