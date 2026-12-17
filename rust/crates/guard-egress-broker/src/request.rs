//! A bounded HTTP/1.1 request head.
//!
//! The broker reads exactly one head per proxy request: the `CONNECT` that
//! opens a tunnel, a plain-HTTP request in absolute form, or a request
//! decrypted under the box authority. Anything ambiguous is refused rather
//! than normalized: folded headers, bare line feeds, control bytes, both a
//! length and a chunked encoding, or two different lengths.

use std::io::Read;

use crate::policy::Refusal;

/// The largest request head, request line and headers together.
pub const MAX_HEAD: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub method: String,
    pub target: String,
    pub version: Version,
    pub headers: Vec<(String, String)>,
    /// Bytes of the head as received, terminator included. Counted against
    /// the web-read budget.
    pub size: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    Http10,
    Http11,
}

/// Read one head. Bytes after the head that arrived in the same read are
/// returned so the caller can forward them first.
pub fn read_head(reader: &mut impl Read) -> Result<(Head, Vec<u8>), Refusal> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(end) = find_terminator(&buffer) {
            let rest = buffer.split_off(end + 4);
            let head = parse_head(&buffer)?;
            return Ok((head, rest));
        }
        if buffer.len() >= MAX_HEAD {
            return Err(Refusal::BadRequest);
        }
        let room = (MAX_HEAD + 4 - buffer.len()).min(chunk.len());
        let read = reader
            .read(&mut chunk[..room])
            .map_err(|_| Refusal::BadRequest)?;
        if read == 0 {
            return Err(Refusal::BadRequest);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn find_terminator(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

pub fn parse_head(bytes: &[u8]) -> Result<Head, Refusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refusal::BadRequest)?;
    let body = text.strip_suffix("\r\n\r\n").unwrap_or(text);
    if body.len() > MAX_HEAD {
        return Err(Refusal::BadRequest);
    }
    let mut lines = body.split("\r\n");
    let request_line = lines.next().ok_or(Refusal::BadRequest)?;
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::BadRequest);
    };
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(Refusal::BadRequest);
    }
    if target.is_empty() || !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Refusal::BadRequest);
    }
    let version = match version {
        "HTTP/1.1" => Version::Http11,
        "HTTP/1.0" => Version::Http10,
        _ => return Err(Refusal::BadRequest),
    };
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(Refusal::BadRequest);
        }
        let (name, value) = line.split_once(':').ok_or(Refusal::BadRequest)?;
        if name.is_empty() || !name.bytes().all(is_token_byte) {
            // A leading space or tab is an obsolete folded line.
            return Err(Refusal::BadRequest);
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(Refusal::BadRequest);
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    Ok(Head {
        method: method.to_owned(),
        target: target.to_owned(),
        version,
        headers,
        size: bytes.len(),
    })
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl Head {
    /// Every value of one header, by case-insensitive name.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The single value of a header. Two values of the same header are
    /// refused rather than resolved one way.
    pub fn single<'a>(&'a self, name: &'a str) -> Result<Option<&'a str>, Refusal> {
        let mut values = self.values(name);
        let first = values.next();
        if values.next().is_some() {
            return Err(Refusal::BadRequest);
        }
        Ok(first)
    }

    /// Whether the request carries a body. A transfer encoding together with
    /// a length is refused (request smuggling).
    pub fn has_body(&self) -> Result<bool, Refusal> {
        let encoding = self.values("transfer-encoding").next().is_some();
        let length = self.single("content-length")?;
        match (encoding, length) {
            (true, Some(_)) => Err(Refusal::BadRequest),
            (true, None) => Ok(true),
            (false, Some(text)) => {
                if text.is_empty() || text.len() > 19 || !text.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Refusal::BadRequest);
                }
                Ok(text.parse::<u64>().map_err(|_| Refusal::BadRequest)? > 0)
            }
            (false, None) => Ok(false),
        }
    }

    /// The headers to send upstream: hop-by-hop and proxy headers removed,
    /// one request per connection.
    pub fn forwarded_headers(&self) -> Vec<(String, String)> {
        let named_in_connection: Vec<String> = self
            .values("connection")
            .flat_map(|value| value.split(','))
            .map(|token| token.trim().to_ascii_lowercase())
            .filter(|token| !token.is_empty())
            .collect();
        let mut headers: Vec<(String, String)> = self
            .headers
            .iter()
            .filter(|(name, _)| {
                let lower = name.to_ascii_lowercase();
                !HOP_BY_HOP.contains(&lower.as_str())
                    && !lower.starts_with("proxy-")
                    && !named_in_connection.contains(&lower)
            })
            .cloned()
            .collect();
        headers.push(("Connection".to_owned(), "close".to_owned()));
        headers
    }
}

const HOP_BY_HOP: &[&str] = &["connection", "keep-alive", "te", "trailer", "upgrade"];

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;
