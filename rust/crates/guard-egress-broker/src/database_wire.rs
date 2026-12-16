//! The database wire protocol, as much of it as the broker speaks
//! (GSB-T222): the startup exchange, message framing and the client side of
//! SCRAM-SHA-256 toward the real server.

use std::io::{self, Read, Write};

use base64::Engine as _;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The protocol version a startup message names (3.0).
pub const PROTOCOL: u32 = 196_608;
pub const SSL_REQUEST: u32 = 80_877_103;
pub const GSS_REQUEST: u32 = 80_877_104;

const STARTUP_LIMIT: usize = 10_000;
/// The largest message the broker reads from a box. A statement or a bound
/// parameter over this is held rather than read in part.
pub const MESSAGE_LIMIT: usize = 8 * 1024 * 1024;

/// Read a box's startup message, answering a request for encryption with
/// `N`: the hop to the broker stays inside the box's own network. Returns
/// the startup parameters, or `None` for a cancel request, another version
/// or a malformed message.
pub fn read_startup(stream: &mut (impl Read + Write)) -> io::Result<Option<Vec<(String, String)>>> {
    for _ in 0..3 {
        let mut length = [0u8; 4];
        stream.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if !(8..=STARTUP_LIMIT).contains(&length) {
            return Ok(None);
        }
        let mut body = vec![0u8; length - 4];
        stream.read_exact(&mut body)?;
        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        match code {
            SSL_REQUEST | GSS_REQUEST if length == 8 => {
                stream.write_all(b"N")?;
                stream.flush()?;
            }
            PROTOCOL => return Ok(parameters(&body[4..])),
            // A cancel request is not passed on. It arrives on a second
            // connection that carries no session token, so the broker
            // cannot tell which lent session it would cancel. A client stops
            // a running read by closing its connection instead, which ends
            // the broker's connection to the database as well.
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn parameters(body: &[u8]) -> Option<Vec<(String, String)>> {
    let mut fields = body.split(|byte| *byte == 0);
    let mut pairs = Vec::new();
    loop {
        let name = fields.next()?;
        if name.is_empty() {
            return (fields.all(<[u8]>::is_empty)).then_some(pairs);
        }
        let value = fields.next()?;
        pairs.push((
            String::from_utf8(name.to_vec()).ok()?,
            String::from_utf8(value.to_vec()).ok()?,
        ));
    }
}

/// A startup message naming `parameters`.
pub fn startup(parameters: &[(&str, &str)]) -> Vec<u8> {
    let mut body = PROTOCOL.to_be_bytes().to_vec();
    for (name, value) in parameters {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut message = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    message.extend_from_slice(&body);
    message
}

/// Read one typed message: its type byte and body. A body over `limit` is
/// an error, so the broker never screens part of a statement.
pub fn read_message(stream: &mut impl Read, limit: usize) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if length < 4 || length - 4 > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message length"));
    }
    let mut body = vec![0u8; length - 4];
    stream.read_exact(&mut body)?;
    Ok((header[0], body))
}

pub fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 5);
    out.push(kind);
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// An error response: `severity`, a SQLSTATE `code` and `text`.
pub fn error(severity: &str, code: &str, text: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (field, value) in [
        (b'S', severity),
        (b'V', severity),
        (b'C', code),
        (b'M', text),
    ] {
        body.push(field);
        body.extend_from_slice(value.as_bytes());
        body.push(0);
    }
    body.push(0);
    message(b'E', &body)
}

pub fn authentication(code: u32) -> Vec<u8> {
    message(b'R', &code.to_be_bytes())
}

/// The text of a `Query` message, or the statement of a `Parse` message.
pub fn statement(kind: u8, body: &[u8]) -> Option<&[u8]> {
    let text = match kind {
        b'Q' => body,
        b'P' => {
            let name_end = body.iter().position(|byte| *byte == 0)?;
            &body[name_end + 1..]
        }
        _ => return None,
    };
    let end = text.iter().position(|byte| *byte == 0)?;
    Some(&text[..end])
}

/// The client side of one SCRAM-SHA-256 exchange, without channel binding.
pub struct Scram {
    nonce: String,
    first_bare: String,
    expected: Option<[u8; 32]>,
}

impl Scram {
    pub fn new() -> Option<Self> {
        let mut raw = [0u8; 18];
        getrandom::fill(&mut raw).ok()?;
        let nonce = base64::engine::general_purpose::STANDARD.encode(raw);
        Some(Scram {
            first_bare: format!("n=,r={nonce}"),
            nonce,
            expected: None,
        })
    }

    /// The initial response message body: mechanism, length, first message.
    pub fn first(&self) -> Vec<u8> {
        let data = format!("n,,{}", self.first_bare);
        let mut body = b"SCRAM-SHA-256\0".to_vec();
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(data.as_bytes());
        body
    }

    /// The final message for the server's first message, or `None` when
    /// that message does not extend this exchange's nonce or is malformed.
    pub fn respond(&mut self, server_first: &[u8], password: &[u8]) -> Option<Vec<u8>> {
        let text = std::str::from_utf8(server_first).ok()?;
        let mut parts = text.split(',');
        let nonce = parts.next()?.strip_prefix("r=")?;
        let salt = parts.next()?.strip_prefix("s=")?;
        let rounds: u32 = parts.next()?.strip_prefix("i=")?.parse().ok()?;
        if !nonce.starts_with(&self.nonce)
            || nonce.len() == self.nonce.len()
            || !(1..=1_000_000).contains(&rounds)
        {
            return None;
        }
        let salt = base64::engine::general_purpose::STANDARD
            .decode(salt)
            .ok()?;
        let prepared = prepare(password);
        let password = prepared.as_deref().map_or(password, Vec::as_slice);
        let salted = Zeroizing::new(salted_password(password, &salt, rounds));
        let client_key = Zeroizing::new(hmac(&*salted, b"Client Key"));
        let stored_key: [u8; 32] = Sha256::digest(*client_key).into();
        let without_proof = format!("c=biws,r={nonce}");
        let auth = format!("{},{text},{without_proof}", self.first_bare);
        let signature = hmac(&stored_key, auth.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(signature)
            .map(|(a, b)| a ^ b)
            .collect();
        let server_key = hmac(&*salted, b"Server Key");
        self.expected = Some(hmac(&server_key, auth.as_bytes()));
        let proof = base64::engine::general_purpose::STANDARD.encode(proof);
        Some(format!("{without_proof},p={proof}").into_bytes())
    }

    /// Whether the server's final message proves it knows the password.
    pub fn verify(&self, server_final: &[u8]) -> bool {
        let Some(expected) = self.expected else {
            return false;
        };
        std::str::from_utf8(server_final)
            .ok()
            .and_then(|text| text.strip_prefix("v="))
            .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
            .is_some_and(|signature| signature == expected)
    }
}

/// The password as PostgreSQL hashes it: SASLprep applied, as the server
/// did when it stored the verifier and as libpq does when it signs in.
/// `None` keeps the raw bytes, which is PostgreSQL's own answer to a
/// password that is not UTF-8 or that SASLprep refuses.
fn prepare(password: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(password).ok()?;
    let prepared = stringprep::saslprep(text).ok()?;
    Some(Zeroizing::new(prepared.as_bytes().to_vec()))
}

/// PBKDF2-HMAC-SHA-256 for one 32-byte block.
fn salted_password(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut first = salt.to_vec();
    first.extend_from_slice(&1u32.to_be_bytes());
    // HMAC keys a longer password by its digest: take it once, not once a
    // round.
    let digest;
    let key = if password.len() > 64 {
        digest = Sha256::digest(password);
        digest.as_slice()
    } else {
        password
    };
    let mut block = hmac(key, &first);
    let mut out = block;
    for _ in 1..rounds {
        block = hmac(key, &block);
        out.iter_mut().zip(block).for_each(|(a, b)| *a ^= b);
    }
    out
}

pub(crate) fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut padded = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        padded[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| padded.iter().map(|key| key ^ byte).collect::<Vec<u8>>();
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(data)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

#[cfg(test)]
#[path = "database_wire_tests.rs"]
mod tests;
