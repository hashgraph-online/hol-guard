//! The credential route (GSB-T081, T085).
//!
//! The broker has terminated the box's TLS to a host it holds a credential
//! for and read one request head. The family's rule decides the rest:
//!
//! - a request the family lends to (a git fetch) goes upstream with every
//!   credential header the box sent removed and the broker's own added;
//! - a held effect (a git push) is refused in the box;
//! - anything else goes upstream as the box sent it, with no credential.
//!
//! The body is read whole, up to a bound, so the known-secret filter sees it
//! before any byte leaves, and it is sent on with a fresh `Content-Length`
//! rather than the box's framing. The response streams back unchanged,
//! except that a response to a lent request is screened as it streams and
//! cut off before a lent value would reach the box.

use std::io::{self, BufRead, BufReader, Read, Write};

use zeroize::Zeroizing;

use crate::audit::{self, Event};
use crate::credential::{family_use, Use};
use crate::host::Destination;
use crate::known_secret::KnownSecrets;
use crate::policy::{Refusal, Route};
use crate::request::Head;
use crate::server::{respond, Shared};
use crate::session::Session;
use crate::splice::copy_bounded;
use crate::terminate::{self, BoxTls};

/// The largest request body the route reads. A fetch negotiation stays far
/// below it; git sends a larger one chunked, which is read the same way.
pub(crate) const MAX_BODY: usize = 8 * 1024 * 1024;
/// The most a compressed body may expand to while the filter reads it.
const MAX_DECODED: u64 = 64 * 1024 * 1024;
/// The most wire bytes a chunked body may take, framing included: size
/// lines, extensions, line ends and trailers on top of the payload.
const MAX_CHUNKED_WIRE: usize = MAX_BODY + MAX_BODY / 8;
/// The most bytes of response heads read before a lent response streams.
const MAX_RESPONSE_HEADS: usize = 64 * 1024;
const MAX_LINE: usize = 1024;
const MAX_TRAILERS: usize = 32;
/// Headers the broker never forwards on this route: the box's framing,
/// which the broker replaces, and its `Expect`, which the broker answers.
const REFRAMED: &[&str] = &["host", "content-length", "transfer-encoding", "expect"];
/// Headers that carry a credential; removed before the broker adds its own.
const CREDENTIAL_HEADERS: &[&str] = &["authorization", "cookie"];

pub(crate) struct Request<'a> {
    pub shared: &'a Shared,
    pub session: &'a Session,
    pub destination: &'a Destination,
    pub name: &'a str,
    pub route: &'a Route,
    pub head: &'a Head,
}

pub(crate) fn forward(box_tls: &mut BoxTls, request: &Request<'_>, rest: &[u8]) -> Event {
    let Request {
        session,
        destination,
        head,
        ..
    } = *request;
    let deny = |box_tls: &mut BoxTls, status, refusal| {
        let _ = respond(box_tls, status, refusal);
        audit::refusal_event(&session.id, refusal, Some(destination))
    };
    let credentials = &session.context.credentials;
    let Some(lent) = credentials.lent(&destination.host) else {
        return deny(box_tls, 502, Refusal::Upstream);
    };
    let usage = family_use(lent.family(), &head.method, &head.target);
    if usage == Use::Held {
        return deny(box_tls, 403, Refusal::HeldEffect);
    }
    let announced = match head.has_body() {
        Ok(announced) => announced,
        Err(refusal) => return deny(box_tls, 400, refusal),
    };
    if announced && expects_continue(head) && continue_box(box_tls).is_err() {
        return audit::refusal_event(&session.id, Refusal::BadRequest, Some(destination));
    }
    let body = match read_body(head, announced, rest, box_tls) {
        Ok(body) => body,
        Err(refusal) => return deny(box_tls, 400, refusal),
    };
    match body_carries(credentials.known(), head, &body) {
        Ok(false) => {}
        Ok(true) => return deny(box_tls, 403, Refusal::KnownSecret),
        Err(refusal) => return deny(box_tls, 403, refusal),
    }
    // A fetch of a repository the workspace's remotes do not name goes on
    // with no credential, as a public read.
    let authorization =
        (usage == Use::Lend && lent.covers(&head.target)).then(|| lent.authorization());
    let host = terminate::host_header(destination, 443);
    let length = (announced || !body.is_empty()).then_some(body.len());
    let outgoing = lent_head(
        head,
        &host,
        authorization.as_deref().map(String::as_str),
        length,
    );
    let mut upstream = match terminate::upstream(request) {
        Ok(upstream) => upstream,
        Err(refusal) => return deny(box_tls, 502, refusal),
    };
    if upstream
        .tls
        .write_all(&outgoing)
        .and_then(|()| upstream.tls.write_all(&body))
        .and_then(|()| upstream.tls.flush())
        .is_err()
    {
        return deny(box_tls, 502, Refusal::Upstream);
    }
    drop(outgoing);
    // A response to a request the broker lent a credential to is screened:
    // a remote that echoes the request's `Authorization` must not hand the
    // credential to the box. The copy stops before a lent value passes. The
    // screen reads raw bytes, so a response in a coding it cannot read is
    // refused before any of it reaches the box.
    // A screen that stops the copy has already sent the box part of the
    // response, so no second status is written; the audit records the stop.
    let (received, stopped) = if authorization.is_some() {
        let mut reader = BufReader::new(&mut upstream.tls);
        let heads = match checked_heads(&mut reader) {
            Ok(heads) => heads,
            Err(refusal) => return deny(box_tls, 502, refusal),
        };
        credentials
            .known()
            .screened_copy(&mut io::Cursor::new(heads).chain(reader), box_tls)
    } else {
        (copy_bounded(&mut upstream.tls, box_tls, u64::MAX).0, false)
    };
    Event {
        sent: (head.size + body.len()) as u64,
        received,
        refusal: stopped
            .then(|| Refusal::KnownSecret.code())
            .or(upstream.through.refusal),
        ..upstream.through
    }
}

/// A lent request's response heads, through the final one. Refused when a
/// head names a content coding, or a transfer coding besides `chunked`,
/// that the screen cannot read, or when the heads do not end in bounds.
pub(crate) fn checked_heads(reader: &mut impl BufRead) -> Result<Vec<u8>, Refusal> {
    let mut heads = Vec::new();
    loop {
        let start = heads.len();
        response_head(reader, &mut heads).ok_or(Refusal::Upstream)?;
        let text = String::from_utf8_lossy(&heads[start..]);
        let mut lines = text.lines();
        let status = lines.next().unwrap_or_default();
        let interim = status
            .split(' ')
            .nth(1)
            .is_some_and(|code| code.len() == 3 && code.starts_with('1') && code != "101");
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let readable: &[&str] = match name.trim().to_ascii_lowercase().as_str() {
                "content-encoding" => &["identity"],
                "transfer-encoding" => &["chunked", "identity"],
                _ => continue,
            };
            let unreadable = value
                .split(',')
                .map(|token| token.trim().to_ascii_lowercase())
                .any(|token| !token.is_empty() && !readable.contains(&token.as_str()));
            if unreadable {
                return Err(Refusal::Upstream);
            }
        }
        if !interim {
            return Ok(heads);
        }
    }
}

/// Append one response head, through its blank line, to `heads`. `None`
/// when the stream ends first or the heads outgrow their bound.
fn response_head(reader: &mut impl BufRead, heads: &mut Vec<u8>) -> Option<()> {
    loop {
        let before = heads.len();
        let room = MAX_RESPONSE_HEADS.checked_sub(before)?;
        (&mut *reader)
            .take(room as u64)
            .read_until(b'\n', heads)
            .ok()?;
        let line = &heads[before..];
        if !line.ends_with(b"\n") {
            return None;
        }
        if line == b"\r\n" || line == b"\n" {
            return Some(());
        }
    }
}

fn expects_continue(head: &Head) -> bool {
    head.values("expect")
        .any(|value| value.eq_ignore_ascii_case("100-continue"))
}

fn continue_box(box_tls: &mut BoxTls) -> io::Result<()> {
    box_tls.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    box_tls.flush()
}

/// The head sent upstream: the box's end-to-end headers less its framing,
/// and on a lent request less its credentials, with the broker's
/// `Authorization` and a `Content-Length` for the body it read.
pub(crate) fn lent_head(
    head: &Head,
    host: &str,
    authorization: Option<&str>,
    length: Option<usize>,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(format!(
        "{} {} HTTP/1.1\r\nHost: {host}\r\n",
        head.method, head.target
    ));
    for (name, value) in head.forwarded_headers() {
        let lower = name.to_ascii_lowercase();
        let lent = authorization.is_some()
            && (CREDENTIAL_HEADERS.contains(&lower.as_str()) || lower == "accept-encoding");
        if REFRAMED.contains(&lower.as_str()) || lent {
            continue;
        }
        out.push_str(&name);
        out.push_str(": ");
        out.push_str(&value);
        out.push_str("\r\n");
    }
    if let Some(authorization) = authorization {
        out.push_str("Authorization: ");
        out.push_str(authorization);
        out.push_str("\r\n");
        // The response is screened as it streams back, which needs it
        // uncompressed.
        out.push_str("Accept-Encoding: identity\r\n");
    }
    if let Some(length) = length {
        out.push_str(&format!("Content-Length: {length}\r\n"));
    }
    out.push_str("\r\n");
    Zeroizing::new(std::mem::take(&mut *out).into_bytes())
}

/// The body the head announces, de-chunked. `rest` holds the bytes already
/// read past the head.
pub(crate) fn read_body(
    head: &Head,
    announced: bool,
    rest: &[u8],
    reader: &mut impl Read,
) -> Result<Vec<u8>, Refusal> {
    if !announced {
        return Ok(Vec::new());
    }
    let mut source = BufReader::new(io::Cursor::new(rest).chain(reader));
    let encodings: Vec<String> = tokens(head, "transfer-encoding");
    match encodings.as_slice() {
        [] => {
            let text = head.single("content-length")?.ok_or(Refusal::BadRequest)?;
            let length: usize = text.parse().map_err(|_| Refusal::BadRequest)?;
            if length > MAX_BODY {
                return Err(Refusal::RequestBody);
            }
            let mut body = vec![0u8; length];
            source
                .read_exact(&mut body)
                .map_err(|_| Refusal::BadRequest)?;
            Ok(body)
        }
        [only] if only == "chunked" => de_chunk(&mut source),
        _ => Err(Refusal::RequestBody),
    }
}

fn tokens(head: &Head, name: &str) -> Vec<String> {
    head.values(name)
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn de_chunk(reader: &mut impl BufRead) -> Result<Vec<u8>, Refusal> {
    let mut body = Vec::new();
    // Wire bytes read so far, checked before each read.
    let mut wire = 0usize;
    let mut spend = |bytes: usize| -> Result<(), Refusal> {
        wire += bytes;
        if wire > MAX_CHUNKED_WIRE {
            Err(Refusal::RequestBody)
        } else {
            Ok(())
        }
    };
    loop {
        let line = read_line(reader)?;
        spend(line.len() + 2)?;
        let size = line.split(';').next().unwrap_or_default().trim();
        if size.is_empty() || size.len() > 8 || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Refusal::BadRequest);
        }
        let size = usize::from_str_radix(size, 16).map_err(|_| Refusal::BadRequest)?;
        if size == 0 {
            for _ in 0..MAX_TRAILERS {
                let trailer = read_line(reader)?;
                spend(trailer.len() + 2)?;
                if trailer.is_empty() {
                    return Ok(body);
                }
            }
            return Err(Refusal::BadRequest);
        }
        if body.len() + size > MAX_BODY {
            return Err(Refusal::RequestBody);
        }
        spend(size + 2)?;
        let start = body.len();
        body.resize(start + size, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|_| Refusal::BadRequest)?;
        let mut end = [0u8; 2];
        reader
            .read_exact(&mut end)
            .map_err(|_| Refusal::BadRequest)?;
        if &end != b"\r\n" {
            return Err(Refusal::BadRequest);
        }
    }
}

fn read_line(reader: &mut impl BufRead) -> Result<String, Refusal> {
    let mut line = Vec::new();
    reader
        .take(MAX_LINE as u64 + 2)
        .read_until(b'\n', &mut line)
        .map_err(|_| Refusal::BadRequest)?;
    let text = line.strip_suffix(b"\r\n").ok_or(Refusal::BadRequest)?;
    String::from_utf8(text.to_vec()).map_err(|_| Refusal::BadRequest)
}

/// Whether the body carries a lent value. A compressed body is read through
/// its decoder; an encoding the filter cannot read is refused.
pub(crate) fn body_carries(
    known: &KnownSecrets,
    head: &Head,
    body: &[u8],
) -> Result<bool, Refusal> {
    if known.is_empty() || body.is_empty() {
        return Ok(false);
    }
    let encodings = tokens(head, "content-encoding");
    let names: Vec<&str> = encodings.iter().map(String::as_str).collect();
    // The raw bytes are read first, whatever the encoding claims.
    if known.found_in(body) {
        return Ok(true);
    }
    match names.as_slice() {
        [] | ["identity"] => Ok(false),
        ["gzip"] | ["x-gzip"] => {
            // Every gzip member, not only the first: a value hidden in a
            // later member is still read.
            let mut decoder = flate2::read::MultiGzDecoder::new(body);
            known
                .found_in_stream(&mut decoder, MAX_DECODED)
                .ok_or(Refusal::RequestBody)
        }
        _ => Err(Refusal::RequestBody),
    }
}

#[cfg(test)]
#[path = "lend_tests.rs"]
mod tests;
