//! BPN-T054: an allowed browser tool call covers the protocol commands it causes.
//!
//! When the MCP relay started the browser itself (`mcp_relay_started_browser.rs`), every protocol
//! command a driver sends comes from a tool call this same process decided. So the call opens a
//! cover for what it is about: its verb, its destination and the site of the page it was allowed
//! on. The cover is armed at the call's final write boundary and closes when the child answers the
//! call or it is not written, as in `browser_relay_cover.rs`. While it is armed, the protocol relay
//! forwards the commands that belong to it (`browser_relay_call_rules.rs`) without asking again.
//!
//! A command no call covers is decided by the resident while some call is in flight. With no call
//! in flight it is held at once: the driver has no reason to send it, whoever asked it to.
//! Commands on Guard's own pages are held before any cover is read.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use guard_browser_relay::command::CommandFacts;
use guard_command::browser_action_project::{
    project_browser_action, BrowserProjection, BrowserProjectionContext,
};
use guard_command::browser_driver_match::{match_browser_driver, BrowserToolCallIdentity};
use guard_command::browser_first_party_drivers::first_party_browser_drivers;
use guard_contracts::BrowserVerbV1;
use serde_json::{Map, Value};

use crate::browser_relay_call_rules::{acts, covers, is_setup, CallScope};

/// The longest a cover stays open when its call is never answered. A page wait or a long script
/// may run for minutes, and every command it sends in that time belongs to it.
const CALL_TTL: Duration = Duration::from_secs(600);
/// The most covers open at once; the oldest is dropped past it.
const MAX_CALLS: usize = 16;
/// How long after a click was answered a download may still begin from it.
const CLICK_TAIL: Duration = Duration::from_secs(5);
/// The most answered clicks kept.
const MAX_CLICKS: usize = 16;
/// The most sites one call keeps for the pages it moved to.
const MAX_ARRIVED: usize = 8;

/// Which covers the MCP relay in this process opens for the calls it allows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Coverage {
    /// No protocol relay runs in this process.
    #[default]
    None,
    /// The driver's browser was named by its configuration: one command per call, on the call's
    /// destination or page (`browser_relay_cover.rs`).
    Named,
    /// Guard started the browser for this exact-pinned driver package: every command that belongs
    /// to the call.
    Started(&'static str),
}

/// What the open covers say about one command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallAnswer {
    Forward,
    /// A call is in flight but the command is not part of it.
    Ask,
    /// No call is in flight.
    Idle,
}

#[derive(Debug)]
struct Call {
    key: String,
    scope: CallScope,
    opened: Instant,
    armed: bool,
    /// The one file this click may bring without a card was handed over.
    brought: bool,
}

impl Call {
    fn clicked(&self, site: &str) -> bool {
        self.armed
            && !self.brought
            && self.scope.verb == BrowserVerbV1::Click
            && self.scope.origin.as_deref() == Some(site)
    }
}

/// The calls one process has in flight.
#[derive(Debug, Default)]
pub(crate) struct Calls {
    open: Vec<Call>,
    /// The latest answered clicks, with the time of each answer.
    clicks: Vec<(Call, Instant)>,
}

/// The calls a decider reads.
pub(crate) type CallLedger = Arc<Mutex<Calls>>;

impl Calls {
    /// Opens an unarmed cover for the allowed call `key`.
    pub(crate) fn open(&mut self, key: &str, scope: CallScope, now: Instant) {
        self.expire(now);
        self.close(key, now);
        if self.open.len() >= MAX_CALLS {
            self.open.remove(0);
        }
        self.open.push(Call {
            key: key.to_owned(),
            scope,
            opened: now,
            armed: false,
            brought: false,
        });
    }

    /// The call is being written to the driver now.
    pub(crate) fn arm(&mut self, key: &str) {
        for call in self.open.iter_mut().filter(|call| call.key == key) {
            call.armed = true;
        }
    }

    /// The call was answered or not written.
    pub(crate) fn close(&mut self, key: &str, now: Instant) {
        for call in self.open.extract_if(.., |call| call.key == key) {
            if call.armed && call.scope.verb == BrowserVerbV1::Click {
                self.clicks.push((call, now));
            }
        }
        let past = self.clicks.len().saturating_sub(MAX_CLICKS);
        self.clicks.drain(..past);
    }

    /// Spends the click on `site` that a download which began at `began` came from. One click
    /// brings one file: a page that sends more has them asked about.
    pub(crate) fn spend_click(&mut self, site: &str, began: Instant) -> bool {
        let open = self
            .open
            .iter_mut()
            .find(|call| call.clicked(site) && call.opened <= began);
        let answered = self.clicks.iter_mut().find(|(call, closed)| {
            call.clicked(site) && call.opened <= began && began <= *closed + CLICK_TAIL
        });
        let Some(call) = open.or(answered.map(|(call, _)| call)) else {
            return false;
        };
        call.brought = true;
        true
    }

    pub(crate) fn answer(&mut self, facts: &CommandFacts, now: Instant) -> CallAnswer {
        self.expire(now);
        if is_setup(facts) {
            return CallAnswer::Forward;
        }
        let mut armed = self.open.iter().filter(|call| call.armed).peekable();
        if armed.peek().is_none() {
            return CallAnswer::Idle;
        }
        if armed.any(|call| covers(&call.scope, facts)) {
            return CallAnswer::Forward;
        }
        CallAnswer::Ask
    }

    /// An armed call that acts on the page was allowed on `site`, so a form that page sends
    /// within its own site belongs to that action.
    pub(crate) fn acts_on(&mut self, site: &str, now: Instant) -> bool {
        self.expire(now);
        self.open.iter().any(|call| {
            call.armed && acts(call.scope.verb) && call.scope.origin.as_deref() == Some(site)
        })
    }

    /// An approved top-level load took the page to `site` while the armed calls ran, so the page
    /// they report on is there now.
    pub(crate) fn arrive(&mut self, site: &str) {
        for call in self.open.iter_mut().filter(|call| call.armed) {
            let arrived = &mut call.scope.arrived;
            if arrived.iter().any(|known| known == site) {
                continue;
            }
            if arrived.len() >= MAX_ARRIVED {
                arrived.remove(0);
            }
            arrived.push(site.to_owned());
        }
    }

    fn expire(&mut self, now: Instant) {
        self.open
            .retain(|call| now.saturating_duration_since(call.opened) < CALL_TTL);
    }
}

/// This process's calls in flight.
pub(crate) fn shared() -> &'static CallLedger {
    static CALLS: OnceLock<CallLedger> = OnceLock::new();
    CALLS.get_or_init(CallLedger::default)
}

/// The ledger behind its lock. Each change to it is one whole step, so a thread that panicked
/// while holding the lock left it usable.
pub(crate) fn lock(ledger: &CallLedger) -> MutexGuard<'_, Calls> {
    ledger.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Opens a cover for the allowed call `params` of the started driver `package`, on `origin`.
pub(crate) fn open(key: &str, package: &str, params: &Map<String, Value>, origin: Option<String>) {
    lock(shared()).open(key, call_scope(package, params, origin), Instant::now());
}

/// [`Calls::arm`] in this process.
pub(crate) fn arm(key: &str) {
    lock(shared()).arm(key);
}

/// [`Calls::close`] in this process.
pub(crate) fn close(key: &str) {
    lock(shared()).close(key, Instant::now());
}

/// A cover for Guard's own page probe, a read-only call the relay writes itself. It closes when
/// dropped.
pub(crate) struct ProbeCover(String);

impl ProbeCover {
    pub(crate) fn new(request: &Value) -> Option<Self> {
        let key = crate::browser_relay_cover::call_key(request)?;
        let scope = CallScope {
            verb: BrowserVerbV1::Read,
            destination: None,
            origin: None,
            arrived: Vec::new(),
        };
        let mut calls = lock(shared());
        calls.open(&key, scope, Instant::now());
        calls.arm(&key);
        Some(Self(key))
    }
}

impl Drop for ProbeCover {
    fn drop(&mut self) {
        close(&self.0);
    }
}

/// What the call is about. A tool its driver's profile does not list is about nothing in
/// particular: it covers only page work, and the resident decides the rest.
fn call_scope(package: &str, params: &Map<String, Value>, origin: Option<String>) -> CallScope {
    let empty = Map::new();
    let arguments = params
        .get("arguments")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let identity = BrowserToolCallIdentity {
        harness_tool_name: name,
        mcp_server_name: None,
        mcp_tool_name: Some(name),
        package: Some(package),
    };
    let projected = match_browser_driver(first_party_browser_drivers(), &identity).map(|matched| {
        project_browser_action(&matched, arguments, &BrowserProjectionContext::default())
    });
    let verb = match projected {
        Some(BrowserProjection::Classified(action)) => action.verb,
        Some(BrowserProjection::Unclassified { .. }) | None => BrowserVerbV1::Other,
    };
    CallScope {
        verb,
        destination: arguments
            .get("url")
            .and_then(Value::as_str)
            .map(str::to_owned),
        origin,
        arrived: Vec::new(),
    }
}

#[cfg(test)]
#[path = "browser_relay_call_cover_tests.rs"]
mod tests;
