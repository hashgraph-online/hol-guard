//! BPN-T041a: a tool that hands a task to its own browser agent.
//!
//! Guard cannot see the steps such an agent takes, so an acting one (`Delegate`) is privileged and
//! no site, category or server grant covers it. One answer can: `session-site`, for one site in one
//! agent session (PRD B2). This module says which calls that answer may cover.
//!
//! - The driver's own table names the tool `delegate`. A script, a cookie write or any other
//!   privileged call never counts.
//! - The browser is not a shared or a remote one, by its launch or by the driver's default.
//! - No text of the call names a step Guard always asks about, such as paying or deleting.
//! - The call sends the agent to no other site, by an address in the task or a list of domains.
//!
//! The last three are read from the arguments, which are not stored. [`stays_on_site`] is asked
//! while the intent is scoped, and a call that fails it is filed with an unclean surface.

use guard_command::browser_first_party_drivers::first_party_delegated_on_shared;
use guard_command::browser_step_kind::text_names_step;
use guard_contracts::BrowserProfileModeV1;
use serde_json::{Map, Value};
use url::Url;

use crate::browser_page_tool_mark::marked;
use crate::context_digest::python_strip;
use crate::mcp_tool_policy_grants::category_for;

/// The risk, and so the grant category, of an acting delegated call.
pub(crate) const DELEGATION_CATEGORY: &str = "browser_privileged";
/// The risk, and so the grant category, of an upload.
pub(crate) const TRANSFER_CATEGORY: &str = "browser_transfer";
/// The grant category of a call to a tool the page offers. No call carries it as a risk: only
/// `browser_page_tool_mark::mark` leads to it.
pub(crate) const PAGE_TOOL_CATEGORY: &str = "browser_page_tool";
#[path = "browser_delegated_task_addresses.rs"]
mod addresses;

const PRIVILEGED_INTENT: &str = "browser.privileged";
const TRANSFER_INTENT: &str = "browser.transfer";
pub(crate) const UPLOAD_VERB: &str = "upload";
pub(crate) const DELEGATE_VERB: &str = "delegate";
/// How deep the text screen looks into nested arguments; deeper ones fail it.
const MAX_DEPTH: usize = 6;

/// Whether a filed or scoped intent hands a task to another agent.
pub(crate) fn delegates(intent: &Map<String, Value>) -> bool {
    let text = |key| intent.get(key).and_then(Value::as_str);
    text("intent") == Some(PRIVILEGED_INTENT) && text("verb") == Some(DELEGATE_VERB)
}

/// Whether a filed or scoped intent sends files to a site. A download never counts.
pub(crate) fn uploads(intent: &Map<String, Value>) -> bool {
    let text = |key| intent.get(key).and_then(Value::as_str);
    text("intent") == Some(TRANSFER_INTENT) && text("verb") == Some(UPLOAD_VERB)
}

/// The category a grant for this intent is filed under: its routine one, the delegated one,
/// that of an upload or that of a tool the page offers.
pub(crate) fn intent_category(intent: &Map<String, Value>) -> Option<&'static str> {
    intent
        .get("intent")
        .and_then(Value::as_str)
        .map(python_strip)
        .and_then(category_for)
        .or_else(|| delegates(intent).then_some(DELEGATION_CATEGORY))
        .or_else(|| uploads(intent).then_some(TRANSFER_CATEGORY))
        .or_else(|| marked(intent).map(|_| PAGE_TOOL_CATEGORY))
}

/// Whether one answer for the site may cover this delegated call.
pub(crate) fn stays_on_site(intent: &Map<String, Value>, arguments: &Map<String, Value>) -> bool {
    let text = |key| intent.get(key).and_then(Value::as_str).unwrap_or_default();
    let profile = intent
        .get("profile_mode")
        .and_then(|mode| serde_json::from_value(mode.clone()).ok())
        .unwrap_or(BrowserProfileModeV1::Unknown);
    if first_party_delegated_on_shared(text("mcp_server_name"), text("mcp_tool_name"), profile) {
        return false;
    }
    let Ok(site) = Url::parse(text("target_origin")) else {
        return false;
    };
    arguments
        .iter()
        .all(|(key, value)| value_stays(key, value, &site, 0))
}

fn value_stays(key: &str, value: &Value, site: &Url, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match value {
        Value::String(text) if names_domains(key) => domain_stays(text, site),
        Value::String(text) => !text_names_step(text) && addresses_stay(text, site),
        Value::Array(items) => items
            .iter()
            .all(|item| value_stays(key, item, site, depth + 1)),
        Value::Object(fields) => fields
            .iter()
            .all(|(key, value)| value_stays(key, value, site, depth + 1)),
        _ => true,
    }
}

/// Whether `key` holds the domains the agent may visit (`allowed_domains`).
fn names_domains(key: &str) -> bool {
    key.to_ascii_lowercase().contains("domain")
}

/// Whether `entry` allows the current site and nothing more: a wildcard or another host is wider.
fn domain_stays(entry: &str, site: &Url) -> bool {
    let entry = entry.trim().to_ascii_lowercase();
    if entry.contains("://") {
        return on_site(&entry, site);
    }
    site.host_str() == Some(entry.trim_end_matches(['/', '.']))
}

/// Whether every address `text` spells is on `site`. A word shaped like a host name counts as an
/// address, so a file name such as `notes.md` costs a card, never a missed site.
fn addresses_stay(text: &str, site: &Url) -> bool {
    addresses::written_in(text)
        .iter()
        .all(|address| address.on(site))
}

fn on_site(address: &str, site: &Url) -> bool {
    Url::parse(address).is_ok_and(|url| url.origin() == site.origin())
}

#[cfg(test)]
#[path = "browser_delegated_task_tests.rs"]
mod tests;
