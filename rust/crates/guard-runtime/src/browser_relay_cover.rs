//! BP-T087: in managed mode, a navigation the MCP relay decided covers the driver's own command.
//!
//! With `HOL_GUARD_BROWSER_RELAY=managed` the MCP relay starts the protocol relay in its own
//! process and points the driver at it (`mcp_relay_browser_managed.rs`). A browser call is then
//! decided twice: once as the MCP call, with its harness session, its card and the user's grant,
//! and again as each protocol command the driver sends for it. The protocol relay has no harness
//! session and decides under its own driver identity, so a `session-site` grant the user gave
//! for the MCP call never matches there, and it held the very navigation the user had allowed.
//!
//! So an allowed call that names a destination opens a cover for its exact URL, keyed by the call's
//! JSON-RPC id. The cover is armed only at the call's final write boundary, after the catalog and
//! quiet-edge checks, right before the relay writes the call to the child
//! (`mcp_relay_core.rs`). The in-process protocol relay forwards one URL-bearing command (a
//! navigation or a new target) to exactly that URL without asking again, and the cover is spent.
//! The cover closes when the child answers that call or it is not written, and never outlives
//! [`COVER_TTL`]. Closing a call removes only its own cover, so a nested call to the same URL
//! cannot spend or close another call's cover. It covers no other command, no other URL and no
//! other process. Commands on Guard's own pages are held before a cover is read.
//!
//! An allowed call that names no destination (a screenshot, say) acts on the page the relay
//! knows. It opens a page cover for that page's origin instead. The protocol relay spends it on one
//! command that names no destination, on exactly that origin, and only when the command is a
//! routine one a `session-site` grant could cover (`relay_verdict` says it is site-grantable: a
//! navigation or an inspection with no sensitive surface). A cookie read, a script or input is
//! decided as before. A URL cover never covers a page command, and a page cover never covers a
//! navigation.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The longest a cover stays open when the MCP call it came from is never answered.
pub(crate) const COVER_TTL: Duration = Duration::from_secs(60);
/// The most covers open at once; the oldest is dropped past it.
pub(crate) const MAX_COVERS: usize = 16;

#[derive(Debug)]
struct Cover {
    call: String,
    url: String,
    opened: Instant,
    armed: bool,
    spent: bool,
    /// A page cover: `url` is the origin of the page the call acts on.
    page: bool,
}

/// The open covers of one process.
#[derive(Debug, Default)]
pub(crate) struct Covers {
    open: Vec<Cover>,
}

impl Covers {
    /// Opens an unarmed cover for `url`, the destination of the allowed call `call`.
    pub(crate) fn open(&mut self, call: &str, url: &str, now: Instant) {
        self.insert(call, url, false, now);
    }

    /// Opens an unarmed page cover for `origin`, the page the allowed call `call` acts on.
    pub(crate) fn open_page(&mut self, call: &str, origin: &str, now: Instant) {
        self.insert(call, origin, true, now);
    }

    fn insert(&mut self, call: &str, url: &str, page: bool, now: Instant) {
        self.expire(now);
        self.close(call);
        if self.open.len() >= MAX_COVERS {
            self.open.remove(0);
        }
        self.open.push(Cover {
            call: call.to_owned(),
            url: url.to_owned(),
            opened: now,
            armed: false,
            spent: false,
            page,
        });
    }

    /// Arms `call`'s cover: the call passed its last checks and is being written now.
    pub(crate) fn arm(&mut self, call: &str) {
        if let Some(cover) = self.open.iter_mut().find(|cover| cover.call == call) {
            cover.armed = true;
        }
    }

    /// Closes `call`'s cover: the call was answered or not written.
    pub(crate) fn close(&mut self, call: &str) {
        self.open.retain(|cover| cover.call != call);
    }

    /// Spends one live armed cover for exactly `url`; whether there was one. The newest call's
    /// cover is spent first: a call nested inside another is written last, and its command is
    /// the one that arrives while the outer call waits.
    pub(crate) fn take(&mut self, url: &str, now: Instant) -> bool {
        self.spend(url, false, now)
    }

    /// Spends one live armed page cover for exactly `origin`; whether there was one.
    pub(crate) fn take_page(&mut self, origin: &str, now: Instant) -> bool {
        self.spend(origin, true, now)
    }

    fn spend(&mut self, url: &str, page: bool, now: Instant) -> bool {
        self.expire(now);
        match self
            .open
            .iter_mut()
            .rev()
            .find(|cover| cover.armed && !cover.spent && cover.page == page && cover.url == url)
        {
            Some(cover) => {
                cover.spent = true;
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

/// The key of the call `message`: its JSON-RPC id, or `None` when it has none.
pub(crate) fn call_key(message: &serde_json::Value) -> Option<String> {
    message
        .get("id")
        .filter(|id| !id.is_null())
        .and_then(|id| serde_json::to_string(id).ok())
}

/// [`Covers::open`] in this process.
pub(crate) fn open(call: &str, url: &str) {
    with(|covers| covers.open(call, url, Instant::now()));
}

/// [`Covers::open_page`] in this process.
pub(crate) fn open_page(call: &str, origin: &str) {
    with(|covers| covers.open_page(call, origin, Instant::now()));
}

/// [`Covers::arm`] in this process for the call `message` about to be written.
pub(crate) fn arm(message: &serde_json::Value) {
    if let Some(call) = call_key(message) {
        with(|covers| covers.arm(&call));
        crate::browser_relay_call_cover::arm(&call);
    }
}

/// [`Covers::close`] in this process.
pub(crate) fn close(call: &str) {
    with(|covers| covers.close(call));
    crate::browser_relay_call_cover::close(call);
    crate::browser_fill_relay::close(call);
}

/// Closes the cover of the call `message` when it was not written or never answered, so an
/// armed cover never outlives a call the child did not take.
pub(crate) fn release(message: &serde_json::Value) {
    if let Some(call) = call_key(message) {
        close(&call);
    }
}

/// [`Covers::take`] in this process; a poisoned ledger covers nothing.
pub(crate) fn take(url: &str) -> bool {
    with(|covers| covers.take(url, Instant::now())).unwrap_or(false)
}

/// [`Covers::take_page`] in this process; a poisoned ledger covers nothing.
pub(crate) fn take_page(origin: &str) -> bool {
    with(|covers| covers.take_page(origin, Instant::now())).unwrap_or(false)
}

#[cfg(test)]
#[path = "browser_relay_cover_tests.rs"]
mod tests;
