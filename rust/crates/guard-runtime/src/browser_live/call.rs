//! The facts of one browser call that the ledger, the cap and the strip record.

use std::path::{Path, PathBuf};

use guard_command::browser_first_party_drivers::{
    first_party_server_driver, BROWSERBASE_DRIVER_ID,
};
use rusqlite::Connection;
use serde_json::{json, Map, Value};

use super::control::{self, Cause, Change};
use super::ledger::{self, Ask};
use super::strip::{self, Action};

pub(crate) const MCP_ROUTE: &str = "mcp";
pub(crate) const HOOK_ROUTE: &str = "hook";

/// One browser call of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Call {
    guard_home: PathBuf,
    pub(crate) key: String,
    harness: String,
    route: &'static str,
    browser: String,
    pub(crate) site: Option<String>,
    verb: &'static str,
    digest: String,
}

/// The word for the step `intent` takes: the high-stakes step when it takes one, else its class.
pub(crate) fn verb(intent: &Value) -> &'static str {
    let named = |key: &str| intent.get(key).and_then(Value::as_str);
    match named("step_kind") {
        Some("pay") => return "pay",
        Some("delete") => return "delete",
        Some("send") => return "send",
        Some("sign_in") => return "sign-in",
        Some("grant_access") => return "grant-access",
        Some("security_setting") => return "security-setting",
        Some("install") => return "install",
        _ => {}
    }
    match named("intent") {
        Some("browser.navigation") => "open",
        Some("browser.inspect") => "read",
        Some("browser.interact") => "act",
        Some("browser.transfer") => "transfer",
        _ => "control",
    }
}

/// The site `intent` names, as an origin.
pub(crate) fn site(intent: &Value) -> Option<String> {
    let named = |key: &str| intent.get(key).and_then(Value::as_str);
    guard_browser_relay::targets::origin(named("target_origin").or_else(|| named("target_url"))?)
}

impl Call {
    /// The call `intent` describes. `page_url` names the site of a step that names none itself.
    pub(crate) fn of(
        guard_home: &Path,
        key: String,
        harness: &str,
        route: &'static str,
        intent: &Value,
        arguments: &Map<String, Value>,
        page_url: Option<&str>,
    ) -> Option<Self> {
        let named = |field: &str| intent.get(field).and_then(Value::as_str);
        let tool = named("mcp_tool_name").unwrap_or_default();
        let bytes = guard_policy_snapshot::canonical_json_bytes(&json!({
            "tool": tool,
            "arguments": arguments,
        }))
        .ok()?;
        let hosted = named("mcp_server_name").and_then(first_party_server_driver)
            == Some(BROWSERBASE_DRIVER_ID);
        let browser = if hosted {
            "provider"
        } else {
            named("profile_mode").unwrap_or("unknown")
        };
        Some(Self {
            guard_home: guard_home.to_owned(),
            key,
            harness: harness.to_owned(),
            route,
            browser: browser.to_owned(),
            site: site(intent).or_else(|| page_url.and_then(guard_browser_relay::targets::origin)),
            verb: verb(intent),
            digest: guard_policy_snapshot::digest_bytes(&bytes),
        })
    }

    /// Records the ask this call raised, once its card is the call's answer. A store that cannot
    /// be written leaves the ask uncounted; the card itself stands either way.
    pub(crate) fn asked(&self) {
        let now = super::now_unix();
        if let Some(store) = super::open(&self.guard_home) {
            let _ = self.seen(&store.connection, now);
            let _ = self.asked_in(&store.connection, now);
        }
    }

    /// `asked` for a review the daemon's own queue filed. That queue has already stored the card,
    /// so an ask past the cap pauses the session behind its card and the next call is refused.
    pub(crate) fn asked_by_daemon(&self) {
        self.over_cap(crate::guard_config_load::browser_ask_cap(&self.guard_home));
        self.asked();
    }

    pub(crate) fn asked_in(
        &self,
        connection: &Connection,
        now_unix: i64,
    ) -> rusqlite::Result<bool> {
        let ask = Ask {
            session_key: &self.key,
            harness: &self.harness,
            route: self.route,
            site: self.site.as_deref(),
            verb: self.verb,
            call_digest: &self.digest,
        };
        ledger::record_in(connection, &ask, now_unix)
    }

    /// Records the step in the session's last actions, once the call is let through.
    pub(crate) fn acted(&self) {
        let now = super::now_unix();
        if let Some(store) = super::open(&self.guard_home) {
            let _ = self.acted_in(&store.connection, now);
        }
    }

    /// `acted` on its own thread: the answer does not wait for it, and a claim still holding its
    /// transaction commits first.
    pub(crate) fn acted_soon(&self) {
        let call = self.clone();
        let _ = std::thread::Builder::new()
            .name("guard-browser-strip".to_owned())
            .spawn(move || call.acted());
    }

    pub(crate) fn acted_in(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        self.seen(connection, now_unix)?;
        let action = Action {
            verb: self.verb,
            site: self.site.as_deref(),
            opens: self.verb == "open",
        };
        strip::acted(connection, &self.key, &action, now_unix)
    }

    fn seen(&self, connection: &Connection, now_unix: i64) -> rusqlite::Result<()> {
        strip::seen(
            connection,
            &self.key,
            &self.harness,
            self.route,
            &self.browser,
            now_unix,
        )
    }

    /// Pauses the session when this ask would pass the cap, and returns the refusal that replaces
    /// its card. The refusal stands even when the pause cannot be written: the asks still in the
    /// window refuse the next one too.
    pub(crate) fn over_cap(&self, cap: usize) -> Option<(&'static str, &'static str)> {
        let now = super::now_unix();
        let store = super::open(&self.guard_home)?;
        self.over_cap_in(&store.connection, cap, now).ok()?
    }

    pub(crate) fn over_cap_in(
        &self,
        connection: &Connection,
        cap: usize,
        now_unix: i64,
    ) -> rusqlite::Result<Option<(&'static str, &'static str)>> {
        let Some(site) = control::over_cap(connection, &self.key, &self.digest, cap, now_unix)?
        else {
            return Ok(None);
        };
        let change = Change::Pause {
            cause: Cause::AskCap,
            site: site.as_deref(),
        };
        let _ = self.seen(connection, now_unix);
        let _ = control::apply(connection, &self.key, &self.harness, change, now_unix);
        Ok(Some((control::PAUSED_REASON, control::CAP_LINE)))
    }
}
