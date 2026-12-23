//! BP-T065 on Claude Code: a browser read that names no page, after a navigation a site grant
//! allowed.
//!
//! A snapshot, a console read or a screenshot names no URL, so the hook cannot tell which site it
//! acts on (PRD 5.5). Codex and Cursor wrap the server in Guard's relay, which confirms the open
//! page (`hook_direct_site_grant_relay.rs`). Claude Code does not, so its hook remembers the page
//! itself:
//!
//! - a navigation a site grant allowed records its origin as pending; its answer confirms it only
//!   when the page the driver reports is on that origin, so a redirect leaves nothing to reuse
//!   ([`bridge::confirm`]);
//! - every other browser MCP call clears what the harness session recorded before any lane decides
//!   it, because a click, a form or a script may leave the page. A clear that fails stops the call
//!   ([`bridge::settle`]);
//! - a routine, read-only call that names no page is then scoped to the recorded origin, and only
//!   the site selectors of that origin may answer it.
//!
//! Only a call with no shared-profile risk is remembered or scoped: a shared profile, or a launch
//! the hook cannot find, may hold pages the agent never opened. Recording is best effort; a store that cannot be read or written remembers
//! nothing, so the hook's review stands.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use guard_command::browser_cli_driver::cli_browser_call;
use guard_contracts::BrowserProfileModeV1;
use rusqlite::Connection;
use serde_json::{Map, Value};

use crate::browser_debug_ports::{harness_session_digest, hex_digest};
use crate::browser_session_store::{
    browser_session, ensure_browser_session_schema, forget_current_origins,
    prune_idle_browser_sessions, record_browser_session, BrowserSessionObservation,
};
use crate::hook_evidence_store_gate::hold_storage_gate;
use crate::local_store_read::{open_read_only_cached, STORE_FILE_NAME};

/// The harness whose hook remembers the page: its servers are not wrapped in Guard's relay.
const HARNESS: &str = "claude-code";
const NAVIGATION_INTENT: &str = "browser.navigation";
/// The risk a launch that may drive the user's own browser profile files.
const SHARED_PROFILE_RISK: &str = "browser_shared_profile";
/// Keeps these sessions apart from the shell-launched ones `browser_debug_ports.rs` records.
const DOMAIN: &str = "hol-guard.hook-browser-page.v1";
const PENDING_DOMAIN: &str = "hol-guard.hook-browser-page-pending.v1";
const BUSY_TIMEOUT: Duration = Duration::from_millis(250);

/// A navigation's page, recorded once a site grant allows the navigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    store: PathBuf,
    harness_session: String,
    driver: String,
    mode: BrowserProfileModeV1,
    origin: String,
}

impl Page {
    /// Records the page for the harness session and driver.
    pub(crate) fn remember(&self) {
        let Some(home) = self.store.parent() else {
            return;
        };
        let Ok(_gate) = hold_storage_gate(home, Duration::ZERO) else {
            return;
        };
        let Some(connection) = writable(&self.store) else {
            return;
        };
        let now = now_unix();
        let _ = prune_idle_browser_sessions(&connection, now);
        let _ = record_browser_session(
            &connection,
            &BrowserSessionObservation {
                session_digest: &pending_digest(&self.driver, &self.harness_session),
                harness: HARNESS,
                harness_session_digest: &self.harness_session,
                driver_identity_hash: &self.driver,
                profile_mode: self.mode,
                origin: Some(&self.origin),
                debugging_port: None,
                now_unix: now,
            },
        );
    }
}

/// The page a navigation in `intent` opens, to remember once a site grant allows it.
pub(crate) fn navigation(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    intent: &Value,
) -> Option<Page> {
    let (harness_session, driver, mode) = scope(harness, payload, intent)?;
    let fields = intent.as_object()?;
    if fields.get("intent").and_then(Value::as_str) != Some(NAVIGATION_INTENT) {
        return None;
    }
    let origin = fields.get("target_origin").and_then(Value::as_str)?;
    Some(Page {
        store: Path::new(guard_home).join(STORE_FILE_NAME),
        harness_session,
        driver,
        mode,
        origin: origin.to_owned(),
    })
}

/// `intent` scoped to the page the harness session last opened with this driver, for a routine
/// read that names no page (`driver` from [`super::relay::untargeted_read`]).
pub(crate) fn scoped_read(
    harness: &str,
    payload: &Map<String, Value>,
    guard_home: &str,
    intent: &Value,
) -> Option<Value> {
    let (harness_session, driver, mode) = scope(harness, payload, intent)?;
    let home = Path::new(guard_home);
    let _gate = hold_storage_gate(home, Duration::ZERO).ok()?;
    let connection = open_read_only_cached(&home.join(STORE_FILE_NAME)).ok()??;
    let digest = session_digest(&driver, &harness_session);
    let session = browser_session(&connection, &digest, now_unix()).ok()??;
    if session.profile_mode != mode || session.driver_identity_hash != driver {
        return None;
    }
    let mut scoped = intent.clone();
    let fields = scoped.as_object_mut()?;
    fields.insert(
        "target_origin".to_owned(),
        Value::String(session.current_origin?),
    );
    fields.remove("target_url");
    fields.remove("site_group");
    Some(scoped)
}

/// Clears every page the harness session recorded, for an MCP call that may change the page. A
/// call outside Claude Code, or one with no session, has nothing recorded.
pub(crate) fn forget(harness: &str, payload: &Map<String, Value>, guard_home: &str) {
    let mcp = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .is_some_and(|name| name.starts_with("mcp__"));
    if harness != HARNESS || !mcp {
        return;
    }
    let Some(harness_session) = harness_session_digest(harness, &Value::Object(payload.clone()))
    else {
        return;
    };
    let home = Path::new(guard_home);
    let Ok(_gate) = hold_storage_gate(home, Duration::ZERO) else {
        return;
    };
    let store = home.join(STORE_FILE_NAME);
    if !store.is_file() {
        return;
    }
    if let Some(connection) = writable(&store) {
        let _ = forget_current_origins(&connection, HARNESS, &harness_session);
    }
}

/// The harness session, driver and profile a page is remembered under, or `None` when this call
/// may not use one.
fn scope(
    harness: &str,
    payload: &Map<String, Value>,
    intent: &Value,
) -> Option<(String, String, BrowserProfileModeV1)> {
    // A command-line driver keeps several browsers apart by its own session names, which the page
    // memory does not hold.
    if harness != HARNESS || cli_browser_call(&Value::Object(payload.clone())).is_some() {
        return None;
    }
    let fields = intent.as_object()?;
    let driver = fields
        .get("driver_identity_hash")
        .and_then(Value::as_str)
        .filter(|hash| !hash.is_empty() && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
    let shared = fields
        .get("risk_categories")
        .and_then(Value::as_array)
        .is_none_or(|risks| risks.iter().any(|risk| risk == SHARED_PROFILE_RISK));
    // A launch that names no profile flag drives the driver's own profile, as the relay reads it.
    let mode = match fields.get("profile_mode").and_then(Value::as_str)? {
        "isolated" => BrowserProfileModeV1::Isolated,
        "dedicated" => BrowserProfileModeV1::Dedicated,
        "unknown" => BrowserProfileModeV1::Unknown,
        _ => return None,
    };
    if shared {
        return None;
    }
    let harness_session = harness_session_digest(harness, &Value::Object(payload.clone()))?;
    Some((harness_session, driver.to_owned(), mode))
}

fn session_digest(driver: &str, harness_session: &str) -> String {
    hex_digest(&format!("{DOMAIN}\0{driver}\0{harness_session}"))
}

/// A granted navigation's page before its answer confirmed it ([`bridge::confirm`]).
fn pending_digest(driver: &str, harness_session: &str) -> String {
    hex_digest(&format!("{PENDING_DOMAIN}\0{driver}\0{harness_session}"))
}

fn writable(store: &Path) -> Option<Connection> {
    let connection = Connection::open(store).ok()?;
    connection.busy_timeout(BUSY_TIMEOUT).ok()?;
    ensure_browser_session_schema(&connection).ok()?;
    Some(connection)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

#[path = "hook_direct_site_grant_page_bridge.rs"]
pub(crate) mod bridge;

#[cfg(test)]
#[path = "hook_direct_site_grant_page_tests.rs"]
mod tests;
