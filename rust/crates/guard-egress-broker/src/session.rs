//! Per-session identity and the web-read budget (GSB-T065, T068, T069).
//!
//! Every box session gets its own proxy credential. The broker serves only
//! requests that present one, so another host process cannot borrow a
//! session's pins, and one session cannot spend another's budget.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use base64::Engine;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::policy::{Context, Refusal};

/// The proxy user name every session presents. The token is the secret.
pub const PROXY_USER: &str = "guard";

/// Outbound bytes a session may send to hosts it has not pinned: request
/// heads and the names it asks the broker to resolve.
pub const DEFAULT_WEB_READ_BUDGET: u64 = 256 * 1024;

pub struct Session {
    pub id: String,
    token: Zeroizing<String>,
    pub context: Context,
    /// The undo-journal session this session serves, written on each of its
    /// connection records ([`crate::audit::Event::journal`]).
    pub journal: Option<String>,
    budget: Budget,
    /// Connections this session holds open now.
    pub(crate) connections: AtomicUsize,
}

pub struct Budget {
    spent: AtomicU64,
    limit: u64,
}

impl Budget {
    pub fn new(limit: u64) -> Self {
        Budget {
            spent: AtomicU64::new(0),
            limit,
        }
    }

    /// Spend `bytes`, or refuse without spending anything.
    pub fn charge(&self, bytes: u64) -> Result<(), Refusal> {
        self.spent
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |spent| {
                spent
                    .checked_add(bytes)
                    .filter(|total| *total <= self.limit)
            })
            .map(|_| ())
            .map_err(|_| Refusal::WebReadBudget)
    }

    pub fn spent(&self) -> u64 {
        self.spent.load(Ordering::SeqCst)
    }
}

impl Session {
    /// A new session with a fresh random identity.
    pub fn new(context: Context, budget: u64) -> Result<Self, getrandom::Error> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id)?;
        let mut token = Zeroizing::new([0u8; 32]);
        getrandom::fill(token.as_mut())?;
        Ok(Session {
            id: hex::encode(id),
            token: Zeroizing::new(hex::encode(token.as_ref())),
            context,
            journal: None,
            budget: Budget::new(budget),
            connections: AtomicUsize::new(0),
        })
    }

    /// `event`, naming the journal session this session serves.
    pub fn stamped(&self, mut event: crate::audit::Event) -> crate::audit::Event {
        event.journal.clone_from(&self.journal);
        event
    }

    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    /// The proxy URL a box uses: `http://guard:<token>@127.0.0.1:<port>`.
    /// It is a secret: it goes into the box's environment and nowhere else.
    pub fn proxy_url(&self, host: &str, port: u16) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "http://{PROXY_USER}:{}@{host}:{port}",
            self.token.as_str()
        ))
    }

    /// The lookup key for this session: a digest of its token, so the
    /// session table never holds the token in a comparable form.
    pub fn key(&self) -> [u8; 32] {
        token_key(self.token.as_bytes())
    }
}

pub fn token_key(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// The token a `Proxy-Authorization` value carries, if it is Basic
/// credentials for [`PROXY_USER`]. Returned as its lookup key.
pub fn presented_key(header: &str) -> Option<[u8; 32]> {
    let (scheme, encoded) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .ok()?,
    );
    let text = std::str::from_utf8(&decoded).ok()?;
    let (user, token) = text.split_once(':')?;
    if user != PROXY_USER || token.len() != 64 {
        return None;
    }
    Some(token_key(token.as_bytes()))
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
