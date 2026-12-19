//! BPN-T060: a tab tool that opens an address is a page open.
//!
//! Playwright MCP opens a tab, switches tabs, closes tabs and lists tabs through one tool,
//! `browser_tabs`, told apart by its `action`. Managing tabs is a privileged step, because a
//! switch can put the agent on a page Guard has not seen. Opening a new tab at an address is not:
//! the call names where it goes, so it is checked on its destination like `browser_navigate`.
//!
//! Only `action: "new"` counts. A `url` beside `select`, `close` or no action is not where the
//! browser goes, so those calls keep the privileged step.

use guard_contracts::{BrowserIntentV1, BrowserVerbV1};
use serde_json::Value;

/// The tab tool this rule reads, by its exact name.
const TAB_TOOL: &str = "browser_tabs";
const NEW_TAB_ACTION: &str = "new";

/// Whether this call of `tool` opens a new tab at `url`.
pub(crate) fn opens_address(tool: &str, action: Option<&Value>, url: Option<&str>) -> bool {
    tool.eq_ignore_ascii_case(TAB_TOOL)
        && action.and_then(Value::as_str) == Some(NEW_TAB_ACTION)
        && url.is_some_and(|url| !url.trim().is_empty())
}

/// The intent of a call classified by its name alone as `intent`, now that its arguments are known.
pub(crate) fn intent_with_arguments(
    intent: BrowserIntentV1,
    tool: &str,
    action: Option<&Value>,
    url: Option<&str>,
) -> BrowserIntentV1 {
    let profiles = crate::browser_provider_switches::browser_protection_mode()
        == crate::browser_provider_switches::BrowserProtectionMode::Current;
    if profiles && opens_address(tool, action, url) {
        return BrowserIntentV1::Navigation;
    }
    intent
}

/// The verb and intent of a call a driver profile types as `verb`.
pub(crate) fn verb_with_arguments(
    verb: BrowserVerbV1,
    intent: BrowserIntentV1,
    tool: &str,
    action: Option<&Value>,
    url: Option<&str>,
) -> (BrowserVerbV1, BrowserIntentV1) {
    if verb == BrowserVerbV1::TabControl && opens_address(tool, action, url) {
        return (BrowserVerbV1::Navigate, BrowserIntentV1::Navigation);
    }
    (verb, intent)
}

#[cfg(test)]
#[path = "browser_new_tab_tests.rs"]
mod tests;
