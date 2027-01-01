//! Private bounded parsing of synthetic discovery frames. No execution or transport.
use super::server_capabilities;
use serde_json::{Map, Number, Value};

const MAX_OUTPUT: usize = 256 * 1024;
const MAX_MESSAGES: usize = 48;
const MAX_DEPTH: usize = 128;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseFailure {
    /// A frame may still be incomplete; no requests may be issued from this read.
    Syntax,
    /// A complete frame violates the discovery contract.
    Contract,
}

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
    fn value(&mut self, depth: usize) -> Result<Value, ParseFailure> {
        if depth > MAX_DEPTH {
            return Err(ParseFailure::Syntax);
        }
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                self.whitespace();
                let mut map = Map::new();
                let mut duplicate = false;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                loop {
                    let key = self.string()?;
                    self.whitespace();
                    self.consume(b':')?;
                    self.whitespace();
                    let value = self.value(depth + 1)?;
                    duplicate |= map.insert(key, value).is_some();
                    self.whitespace();
                    if self.peek() == Some(b'}') {
                        self.pos += 1;
                        break;
                    }
                    self.consume(b',')?;
                    self.whitespace();
                }
                if duplicate {
                    return Err(ParseFailure::Contract);
                }
                Ok(Value::Object(map))
            }
            Some(b'[') => {
                self.pos += 1;
                self.whitespace();
                let mut list = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Value::Array(list));
                }
                loop {
                    list.push(self.value(depth + 1)?);
                    self.whitespace();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                    self.consume(b',')?;
                    self.whitespace();
                }
                Ok(Value::Array(list))
            }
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
pub fn parse_frames(
    stdout: &[u8],
    session: bool,
    march_response: bool,
) -> Result<Vec<Value>, ParseFailure> {
    if stdout.len() > MAX_OUTPUT {
        return Err(ParseFailure::Contract);
    }
    std::str::from_utf8(stdout).map_err(|_| ParseFailure::Syntax)?;
    let mut p = Parser {
        data: stdout,
        pos: 0,
    };
    let mut messages = Vec::new();
    let mut batch_allowed = march_response;
    let mut work = p.data.len().saturating_mul(2).max(1);
    while p.pos < p.data.len() {
        work = work.checked_sub(1).ok_or(ParseFailure::Syntax)?;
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
                let len = content_length(&tail[..end]).ok_or(ParseFailure::Syntax)?;
                let body_start = p.pos + end + sep;
                let body_end = body_start.checked_add(len).ok_or(ParseFailure::Syntax)?;
                let body = p
                    .data
                    .get(body_start..body_end)
                    .ok_or(ParseFailure::Syntax)?;
                let mut bounded = Parser { data: body, pos: 0 };
                bounded.whitespace();
                let value = bounded.value(0)?;
                bounded.whitespace();
                if bounded.pos != body.len() {
                    return Err(ParseFailure::Syntax);
                }
                p.pos = body_end;
                frame = Some(value);
            }
        }
        let value = match frame {
            Some(v) => v,
            None => {
                // Python raw_decode strips Unicode leading whitespace.
                let tail =
                    std::str::from_utf8(&p.data[p.pos..]).map_err(|_| ParseFailure::Syntax)?;
                let trimmed = tail.trim_start_matches(|c: char| {
                    c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}')
                });
                p.pos += tail.len() - trimmed.len();
                p.value(0)?
            }
        };
        if march_response && !messages.is_empty() {
            return Err(ParseFailure::Contract);
        }
        let batched = value.is_array();
        let items = if let Value::Array(items) = value {
            if !batch_allowed || items.is_empty() {
                return Err(ParseFailure::Contract);
            }
            items
        } else {
            vec![value]
        };
        if messages.len() + items.len() > MAX_MESSAGES {
            return Err(ParseFailure::Contract);
        }
        for item in items {
            if !item.is_object() || item.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(ParseFailure::Contract);
            }
            if batched && !batch_member(&item, session) {
                return Err(ParseFailure::Contract);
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
mod tests {
    use super::*;
    #[test]
    fn historical_synthetic_frames() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-discovery-oracle.json.gz"
        ));
        for row in rows.iter().filter(|r| r["op"] == "discovery_pages") {
            let session = row["request"]["protocol"] != "2026-07-28";
            let advances = row["result"]["advances"].as_array().unwrap();
            for (i, a) in advances.iter().enumerate() {
                let raw = a["stdout"].as_str().unwrap();
                let parsed = parse_frames(raw.as_bytes(), session, false);
                if row["request"]["variant"] == "partial_frame" && i == 1 {
                    assert_eq!(parsed, Err(ParseFailure::Syntax));
                } else {
                    assert!(parsed.is_ok(), "{}", a);
                }
            }
        }
    }
    #[test]
    fn strict_synthetic_controls() {
        for raw in [
            r#"{"jsonrpc":"2.0","result":{"name":"a","name":"b"}}"#,
            r#"{"jsonrpc":"2.0","result":{"n":1e500}}"#,
            r#"{"jsonrpc":"2.0","result":{"n":NaN}}"#,
            r#"{"jsonrpc":"2.0","result":{"a":1,"\u0061":2}}"#,
            r#"[{"jsonrpc":"2.0"}]"#,
        ] {
            assert_eq!(
                parse_frames(raw.as_bytes(), false, false),
                Err(ParseFailure::Contract),
                "{raw}"
            );
        }
        let raw = r#"{"jsonrpc":"2.0","result":{"n":1.00000000000000000001}}"#;
        let parsed = parse_frames(raw.as_bytes(), false, false).unwrap();
        assert_eq!(
            parsed[0]["result"]["n"].to_string(),
            "1.00000000000000000001"
        );
        let framed = format!("Content-Length: {}\r\n\r\n{}", raw.len(), raw);
        assert_eq!(
            parse_frames(framed.as_bytes(), false, false).unwrap(),
            parsed
        );
        assert_eq!(
            parse_frames(&framed.as_bytes()[..framed.len() - 1], false, false),
            Err(ParseFailure::Syntax)
        );
    }
}

#[cfg(test)]
mod extended_tests {
    use super::*;
    #[test]
    fn frame_grammar_historical_vectors() {
        let rows: Vec<Value> = crate::scanner_mcp_discovery::test_oracle(include_bytes!(
            "../../hol-mcp-frames-oracle.json.gz"
        ));
        let mut discrepancies = 0;
        for row in rows {
            let actual = parse_frames(
                row["raw"].as_str().unwrap().as_bytes(),
                row["session"].as_bool().unwrap(),
                row["march"].as_bool().unwrap(),
            );
            let status = match &actual {
                Ok(_) => "ok",
                Err(ParseFailure::Syntax) => "Syntax",
                Err(ParseFailure::Contract) => "Contract",
            };
            if status != row["status"] || actual.as_ref().is_ok_and(|v| row["count"] != v.len()) {
                eprintln!("mismatch {row} actual={status}");
                discrepancies += 1;
            }
        }
        assert_eq!(discrepancies, 0);
    }
}
