//! Signature version 4, as the broker applies it (GSB-T220).
//!
//! The box's cloud CLI signs each request with a placeholder key. The broker
//! discards that signature and signs the request it actually sends with the
//! person's key. Nothing here reads the network or the clock: the caller
//! hands in the request parts and the time, so the signature is a pure
//! function of them and testable against the published examples.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const BLOCK: usize = 64;

/// The key pair a request is signed with.
pub(crate) struct Key<'a> {
    pub access_key: &'a str,
    pub secret: &'a str,
}

/// The parts of the request the signature covers.
pub(crate) struct Signed<'a> {
    pub method: &'a str,
    /// The canonical path, already encoded as the service expects.
    pub path: &'a str,
    /// The canonical query: sorted, each name and value encoded once.
    pub query: &'a str,
    /// Lowercase names with their canonical values, sorted by name.
    pub headers: &'a [(String, String)],
    pub payload_hash: &'a str,
    /// `YYYYMMDD'T'HHMMSS'Z'`.
    pub time: &'a str,
    pub region: &'a str,
    pub service: &'a str,
}

/// The `Authorization` value for `request` under `key`.
pub(crate) fn authorization(key: &Key<'_>, request: &Signed<'_>) -> Zeroizing<String> {
    let date = &request.time[..8.min(request.time.len())];
    let scope = format!("{date}/{}/{}/aws4_request", request.region, request.service);
    let names = request
        .headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let mut canonical = format!("{}\n{}\n{}\n", request.method, request.path, request.query);
    for (name, value) in request.headers {
        canonical.push_str(name);
        canonical.push(':');
        canonical.push_str(value);
        canonical.push('\n');
    }
    canonical.push('\n');
    canonical.push_str(&names);
    canonical.push('\n');
    canonical.push_str(request.payload_hash);
    let to_sign = format!(
        "{ALGORITHM}\n{}\n{scope}\n{}",
        request.time,
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let mut secret = Zeroizing::new(String::from("AWS4"));
    secret.push_str(key.secret);
    let mut derived = hmac(secret.as_bytes(), date.as_bytes());
    for part in [request.region, request.service, "aws4_request"] {
        derived = hmac(derived.as_slice(), part.as_bytes());
    }
    let signature = hex::encode(hmac(derived.as_slice(), to_sign.as_bytes()).as_slice());
    Zeroizing::new(format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={names}, Signature={signature}",
        key.access_key
    ))
}

/// HMAC-SHA-256 (RFC 2104).
pub(crate) fn hmac(key: &[u8], message: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut block = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| {
        let mut padded = Zeroizing::new([0u8; BLOCK]);
        for (out, key_byte) in padded.iter_mut().zip(block.iter()) {
            *out = key_byte ^ byte;
        }
        padded
    };
    let inner = Sha256::new()
        .chain_update(pad(0x36).as_slice())
        .chain_update(message)
        .finalize();
    let outer = Sha256::new()
        .chain_update(pad(0x5c).as_slice())
        .chain_update(inner)
        .finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&outer);
    out
}

/// Percent-encode every byte outside the unreserved set; `/` too unless
/// `keep_slash`.
pub(crate) fn encode(text: &[u8], keep_slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for &byte in text {
        let plain = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && byte == b'/');
        if plain {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Decode `%XX` escapes. A malformed escape is `None`. A `+` stays a `+`:
/// the services read the query that way.
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let pair = text.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(pair, 16).ok()?);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    Some(out)
}

/// The canonical query of `query` as sent: each name and value decoded and
/// encoded once, sorted by name and then value. `None` when an escape is
/// malformed.
pub(crate) fn canonical_query(query: &str) -> Option<String> {
    let mut pairs = Vec::new();
    for part in query.split('&').filter(|part| !part.is_empty()) {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((
            encode(&decode(name)?, false),
            encode(&decode(value)?, false),
        ));
    }
    pairs.sort();
    Some(
        pairs
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("&"),
    )
}

/// A header value as the signature reads it: trimmed, inner runs of spaces
/// made one.
pub(crate) fn canonical_value(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
#[path = "cloud_sign_tests.rs"]
mod tests;
