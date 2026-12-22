//! BP-T087: a relayed DevTools protocol command as a normalized browser intent.
//!
//! The protocol relay presents each command as a call of the `protocol` tool on the
//! `hol-guard-cdp-relay` server, with arguments `{"method": ..., "params": {...}}`. No server-name
//! or operation pattern names that call, so until now it normalized to no browser intent: the
//! filed review carried no site and no site grant could cover a relayed command.
//!
//! The intent comes from the same projection the relay decides with (`relay_action`, through the
//! CDP verb table), so a relayed command and its review agree on what it is:
//!
//! - its kind is the verb table's (`Page.navigate` is a navigation, `Page.captureScreenshot` an
//!   inspection, an unlisted method privileged);
//! - its destination is `params.url`, read only for the commands that take a destination
//!   (`Page.navigate`, `Target.createTarget`), as the relay and the CDP projection read it;
//! - a page load that sends a form to another site carries `params.method`, and is an interaction
//!   with its destination, not a read of it (BPN-T059);
//! - its sensitive surfaces add the verb table's to the generic screens, so a cookie read stays a
//!   cookie read;
//! - its profile is always a remote-debugging profile, because the relay attaches to a browser's
//!   debugging endpoint. Only a `session-site` grant may cover such a call.

use guard_contracts::{BrowserIntentV1, BrowserSensitiveSurfaceV1};
use serde_json::Value;

use crate::browser_relay_action::{
    relay_action, RelayCommand, RelayContext, RELAY_SERVER_NAME, RELAY_TOOL,
};

/// The commands that name a destination URL, as the relay and the CDP projection list them.
const URL_BEARING: [&str; 2] = ["Page.navigate", "Target.createTarget"];

/// What a relayed command normalizes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayedCall<'a> {
    pub(crate) intent: BrowserIntentV1,
    /// The destination of a URL-bearing command.
    pub(crate) url: Option<&'a str>,
    pub(crate) sensitive_surfaces: Vec<BrowserSensitiveSurfaceV1>,
}

/// Whether `operation` on `server` is the protocol relay's one tool.
pub(crate) fn is_relayed(server: &str, operation: &str) -> bool {
    server == RELAY_SERVER_NAME && operation == RELAY_TOOL
}

/// The relayed command named by a `protocol` call's `method` and `params` arguments, or none
/// when it names no method.
pub(crate) fn relayed_call<'a>(
    method: Option<&'a Value>,
    params: Option<&'a Value>,
) -> Option<RelayedCall<'a>> {
    let method = method?.as_str().filter(|method| !method.is_empty())?;
    let url_bearing = URL_BEARING.contains(&method);
    let url = params
        .and_then(Value::as_object)
        .and_then(|params| params.get("url"))
        .and_then(Value::as_str)
        .filter(|url| url_bearing && !url.is_empty());
    let command = RelayCommand {
        method,
        url_bearing,
        destination: url,
        site: None,
        sends_form: crate::browser_action_project::sends_form(
            method,
            params.and_then(Value::as_object),
        ),
    };
    let action = relay_action(&command, &RelayContext::default());
    Some(RelayedCall {
        intent: action.intent,
        url,
        sensitive_surfaces: action.sensitive_surface_flags,
    })
}

#[cfg(test)]
#[path = "browser_relay_intent_tests.rs"]
mod tests;
