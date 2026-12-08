//! The WebSocket opening handshake, on both sides of the relay.
//!
//! Toward the driver the relay is the server: [`parse_upgrade_request`] reads the driver's
//! upgrade and [`upgrade_response`] answers it. Toward the browser the relay is the client:
//! [`client_request`] builds the upgrade and [`check_upgrade_response`] checks the answer.
//! Extensions are never negotiated (ADR 0017): an offered one is declined by leaving it out of
//! the answer, and an upstream answer that selects one is refused.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use sha1::{Digest, Sha1};

use crate::caps::HANDSHAKE_HEAD_BYTES;

const ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HEADERS: usize = 64;

/// The parts of a driver's upgrade request the relay uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeRequest {
    pub path: String,
    pub key: String,
}

/// A plain HTTP request on the listener, such as a discovery read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Upgrade(UpgradeRequest),
    Get { path: String },
}

/// Why a handshake was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    HeadTooLarge,
    Malformed,
    MethodNotAllowed,
    /// An upgrade without `Upgrade: websocket` and `Connection: upgrade`.
    NotUpgrade,
    UnsupportedVersion,
    InvalidKey,
    /// The upstream answer was not `101 Switching Protocols`.
    UpstreamRefused,
    /// The upstream `Sec-WebSocket-Accept` does not match the key.
    AcceptMismatch,
    /// The upstream answer selects an extension or a subprotocol.
    UpstreamNegotiated,
}

/// Reads one request head from the front of `buf`.
///
/// Returns the request and the head's length, or `Ok(None)` when more bytes are needed. A head
/// longer than the cap is refused before it completes.
pub fn parse_request(buf: &[u8]) -> Result<Option<(Request, usize)>, HandshakeError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    let length = match request.parse(buf) {
        Ok(httparse::Status::Complete(length)) => length,
        Ok(httparse::Status::Partial) if buf.len() >= HANDSHAKE_HEAD_BYTES => {
            return Err(HandshakeError::HeadTooLarge)
        }
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(HandshakeError::Malformed),
    };
    if length > HANDSHAKE_HEAD_BYTES {
        return Err(HandshakeError::HeadTooLarge);
    }
    if request.method != Some("GET") {
        return Err(HandshakeError::MethodNotAllowed);
    }
    let path = request.path.ok_or(HandshakeError::Malformed)?.to_owned();
    let headers = request.headers;
    if header(headers, "upgrade").is_none() {
        return Ok(Some((Request::Get { path }, length)));
    }
    if !has_token(headers, "upgrade", "websocket") || !has_token(headers, "connection", "upgrade") {
        return Err(HandshakeError::NotUpgrade);
    }
    if header(headers, "sec-websocket-version") != Some("13") {
        return Err(HandshakeError::UnsupportedVersion);
    }
    let key = header(headers, "sec-websocket-key").ok_or(HandshakeError::InvalidKey)?;
    match STANDARD.decode(key) {
        Ok(raw) if raw.len() == 16 => {}
        _ => return Err(HandshakeError::InvalidKey),
    }
    let key = key.to_owned();
    Ok(Some((
        Request::Upgrade(UpgradeRequest { path, key }),
        length,
    )))
}

/// The `Sec-WebSocket-Accept` value for `key`.
pub fn accept_key(key: &str) -> String {
    let mut digest = Sha1::new();
    digest.update(key.as_bytes());
    digest.update(ACCEPT_GUID.as_bytes());
    STANDARD.encode(digest.finalize())
}

/// The relay's answer to a driver's upgrade. It names no extension and no subprotocol.
pub fn upgrade_response(key: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept_key(key)
    )
    .into_bytes()
}

/// A fresh `Sec-WebSocket-Key` for the upstream upgrade.
pub fn new_client_key() -> Result<String, getrandom::Error> {
    let mut raw = [0_u8; 16];
    getrandom::fill(&mut raw)?;
    Ok(STANDARD.encode(raw))
}

/// The relay's upgrade toward the browser. `extra` carries a hosted session's own header; its
/// value is used here only and never kept by this module.
///
/// The host and path come from the browser's discovery answer and the header from the operator,
/// so each is checked: a header name must be an HTTP token, and no part may hold a control
/// character or, for the host and path, a space.
pub fn client_request(
    host: &str,
    path: &str,
    key: &str,
    extra: Option<(&str, &str)>,
) -> Result<Vec<u8>, HandshakeError> {
    if !request_target_text(host) || !request_target_text(path) || !path.starts_with('/') {
        return Err(HandshakeError::Malformed);
    }
    let mut head = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    );
    if let Some((name, value)) = extra {
        if !header_name(name) || !header_value(value) {
            return Err(HandshakeError::Malformed);
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    Ok(head.into_bytes())
}

fn request_target_text(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_graphic())
}

fn header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (byte >= 0x20 && byte != 0x7F))
}

/// Checks the browser's answer to [`client_request`]. Returns the head's length, or `Ok(None)`
/// when more bytes are needed.
pub fn check_upgrade_response(buf: &[u8], key: &str) -> Result<Option<usize>, HandshakeError> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    let length = match response.parse(buf) {
        Ok(httparse::Status::Complete(length)) => length,
        Ok(httparse::Status::Partial) if buf.len() >= HANDSHAKE_HEAD_BYTES => {
            return Err(HandshakeError::HeadTooLarge)
        }
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(_) => return Err(HandshakeError::Malformed),
    };
    if length > HANDSHAKE_HEAD_BYTES {
        return Err(HandshakeError::HeadTooLarge);
    }
    if response.code != Some(101) {
        return Err(HandshakeError::UpstreamRefused);
    }
    let headers = response.headers;
    if !has_token(headers, "upgrade", "websocket") || !has_token(headers, "connection", "upgrade") {
        return Err(HandshakeError::NotUpgrade);
    }
    if header(headers, "sec-websocket-accept") != Some(accept_key(key).as_str()) {
        return Err(HandshakeError::AcceptMismatch);
    }
    if header(headers, "sec-websocket-extensions").is_some()
        || header(headers, "sec-websocket-protocol").is_some()
    {
        return Err(HandshakeError::UpstreamNegotiated);
    }
    Ok(Some(length))
}

fn header<'a>(headers: &[httparse::Header<'a>], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(name))
        .and_then(|header| std::str::from_utf8(header.value).ok())
        .map(str::trim)
}

fn has_token(headers: &[httparse::Header<'_>], name: &str, token: &str) -> bool {
    headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case(name))
        .filter_map(|header| std::str::from_utf8(header.value).ok())
        .flat_map(|value| value.split(','))
        .any(|item| item.trim().eq_ignore_ascii_case(token))
}
