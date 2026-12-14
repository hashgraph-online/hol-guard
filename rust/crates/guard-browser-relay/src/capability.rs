//! The listener capability (ADR 0017): a random path prefix only the launched client knows.
//!
//! Discovery reads and the WebSocket upgrade are served only under `/<capability>/`. Any other
//! path is refused before a frame is read.

use std::fmt;

/// Bytes of randomness in a capability. ADR 0017 asks for at least 128 bits.
const CAPABILITY_BYTES: usize = 32;

/// A listener's capability.
#[derive(Clone, PartialEq, Eq)]
pub struct Capability {
    token: String,
}

impl fmt::Debug for Capability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Capability(<redacted>)")
    }
}

/// Where a request on the listener goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route<'a> {
    /// `/json/version`.
    Version,
    /// `/json/list`, or its alias `/json`.
    List,
    /// A WebSocket upgrade for this upstream path, such as `/devtools/page/<id>`.
    Socket(&'a str),
}

impl Capability {
    /// A fresh capability from the operating system's random source.
    pub fn new() -> Result<Self, getrandom::Error> {
        let mut raw = [0_u8; CAPABILITY_BYTES];
        getrandom::fill(&mut raw)?;
        Ok(Self { token: hex(&raw) })
    }

    /// The path prefix to hand to the one client the listener serves, such as `/<token>`.
    pub fn prefix(&self) -> String {
        format!("/{}", self.token)
    }

    /// Routes a request path. `None` means refuse it: the path does not carry this capability,
    /// or it names something the relay does not serve.
    pub fn route<'a>(&self, path: &'a str) -> Option<Route<'a>> {
        let rest = path.strip_prefix('/')?;
        let split = rest.find('/')?;
        let (token, rest) = rest.split_at(split);
        if !same_text(token, &self.token) {
            return None;
        }
        match rest {
            // Playwright asks for discovery with a trailing slash.
            "/json/version" | "/json/version/" => Some(Route::Version),
            "/json/list" | "/json/list/" | "/json" | "/json/" => Some(Route::List),
            socket if socket_path(socket) => Some(Route::Socket(socket)),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_token(token: &str) -> Self {
        Self {
            token: token.to_owned(),
        }
    }
}

/// An upstream socket path: `/devtools/<kind>/<id>` with plain id characters only.
pub(crate) fn socket_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/devtools/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(kind), Some(id), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    matches!(kind, "browser" | "page")
        && !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Compares without stopping at the first differing byte.
fn same_text(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0F)]));
    }
    out
}
