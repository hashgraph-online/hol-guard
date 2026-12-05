//! BP-T087: in managed mode, a navigation the MCP relay decided covers the driver's own command.
//!
//! With `HOL_GUARD_BROWSER_RELAY=managed` the MCP relay starts the protocol relay in its own
//! process and points the driver at it (`mcp_relay_browser_managed.rs`). A browser call is then
//! decided twice: once as the MCP call, with its harness session, its card and the user's grant,
//! and again as each protocol command the driver sends for it. The protocol relay has no harness
//! session and decides under its own driver identity, so a `session-site` grant the user gave
//! for the MCP call never matches there, and it held the very navigation the user had allowed.
//!
//! So while the MCP relay has an allowed call that names a destination in flight, that call opens
//! a cover for its exact URL. The in-process protocol relay forwards one URL-bearing command to
//! exactly that URL without asking again, and the cover is spent. A cover lives only until the
//! child answers the MCP call, and never longer than [`COVER_TTL`]. It covers no other command,
//! no other URL and no other process: a command the driver sends on its own, or a navigation
//! elsewhere, is decided as before. Commands on Guard's own pages are held before a cover is read.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The longest a cover stays open when the MCP call it came from is never answered.
pub(crate) const COVER_TTL: Duration = Duration::from_secs(60);
/// The most covers open at once; the oldest is dropped past it.
pub(crate) const MAX_COVERS: usize = 16;

#[derive(Debug)]
struct Cover {
    url: String,
    opened: Instant,
}

/// The open covers of one process.
#[derive(Debug, Default)]
pub(crate) struct Covers {
    open: Vec<Cover>,
}

impl Covers {
    /// Opens a cover for `url`, an allowed MCP call's destination.
    pub(crate) fn open(&mut self, url: &str, now: Instant) {
        self.expire(now);
        if self.open.len() >= MAX_COVERS {
            self.open.remove(0);
        }
        self.open.push(Cover {
            url: url.to_owned(),
            opened: now,
        });
    }

    /// Closes one open cover for `url`: the MCP call that opened it was answered or not written.
    pub(crate) fn close(&mut self, url: &str) {
        if let Some(index) = self.open.iter().position(|cover| cover.url == url) {
            self.open.remove(index);
        }
    }

    /// Spends one live cover for exactly `url`; whether there was one.
    pub(crate) fn take(&mut self, url: &str, now: Instant) -> bool {
        self.expire(now);
        match self.open.iter().position(|cover| cover.url == url) {
            Some(index) => {
                self.open.remove(index);
                true
            }
            None => false,
        }
    }

    fn expire(&mut self, now: Instant) {
        self.open
            .retain(|cover| now.saturating_duration_since(cover.opened) < COVER_TTL);
    }
}

fn shared() -> &'static Mutex<Covers> {
    static COVERS: OnceLock<Mutex<Covers>> = OnceLock::new();
    COVERS.get_or_init(Mutex::default)
}

fn with<T>(apply: impl FnOnce(&mut Covers) -> T) -> Option<T> {
    shared().lock().ok().map(|mut covers| apply(&mut covers))
}

/// The destination an MCP call's arguments name: its `url`, when that is an http(s) URL.
pub(crate) fn call_destination(
    params: &serde_json::Map<String, serde_json::Value>,
) -> Option<&str> {
    let url = params.get("arguments")?.get("url")?.as_str()?;
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://")).then_some(url)
}

/// [`Covers::open`] in this process.
pub(crate) fn open(url: &str) {
    with(|covers| covers.open(url, Instant::now()));
}

/// [`Covers::close`] in this process.
pub(crate) fn close(url: &str) {
    with(|covers| covers.close(url));
}

/// [`Covers::take`] in this process; a poisoned ledger covers nothing.
pub(crate) fn take(url: &str) -> bool {
    with(|covers| covers.take(url, Instant::now())).unwrap_or(false)
}

#[cfg(test)]
#[path = "browser_relay_cover_tests.rs"]
mod tests;
