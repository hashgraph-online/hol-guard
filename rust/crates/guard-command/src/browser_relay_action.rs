//! One DevTools protocol command seen by the relay (ADR 0017, PRD 5.6), as a browser action.
//!
//! The relay reduces a driver's command to its method and the site it acts on: the destination of
//! a URL-bearing command, else the tracked origin of its frame or target. The CDP projection reads
//! no other parameter, so no other parameter is passed in. This module turns that into the same
//! [`BrowserActionV2`] a `cdpPassthrough` tool call projects to (the verb comes from the CDP
//! table), and names what the decision may do with it.
//!
//! The relay attaches to a browser's debugging endpoint, so its session is a remote-debugging
//! profile. Under that profile only a `session-site` grant may cover a call, and only a call with a
//! clean surface (`browser_grant_eligibility.rs` in the runtime). A protocol command carries no
//! element or input facts, so only navigation and inspection with no sensitive surface are offered
//! a site grant here; interaction keeps its review. A command with no known site is never covered
//! by a site grant. A command on one of Guard's own origins is blocked.

use guard_contracts::{
    BrowserActionV2, BrowserDriverTrustClassV1, BrowserIntentV1, BrowserProfileModeV1,
    BrowserTargetV2,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

use crate::browser_action_project::{
    project_browser_action, BrowserProjection, BrowserProjectionContext,
};
use crate::browser_action_target::{browser_target, empty_target};
use crate::browser_driver_compile::{
    CompiledBrowserDriverMatchV1, CompiledBrowserDriverV1, CompiledBrowserProfileFlagsV1,
    CompiledBrowserToolV1,
};
use crate::browser_driver_match::{BrowserDriverMatch, BrowserDriverMatchKind};
use crate::browser_guard_origin::is_guard_origin;

/// The driver id every relayed command carries: the shipped `browser.cdp-relay` profile.
pub const RELAY_DRIVER_ID: &str = crate::browser_first_party_drivers::CDP_RELAY_DRIVER_ID;
/// The harness name the relay's actions carry.
pub const RELAY_HARNESS: &str = "cdp-relay";
/// The MCP server name the runtime presents relayed commands under, which the profile matches.
pub const RELAY_SERVER_NAME: &str = "hol-guard-cdp-relay";
/// The profile's one tool. Its arguments are `{"method": ..., "params": {...}}`.
pub const RELAY_TOOL: &str = "protocol";

/// What the relay knows about one command.
#[derive(Debug, Clone, Copy)]
pub struct RelayCommand<'a> {
    /// `Domain.method`, already validated by the relay.
    pub method: &'a str,
    /// The command names a destination URL (`Page.navigate`, `Target.createTarget`).
    pub url_bearing: bool,
    /// The bounded destination URL of a URL-bearing command.
    pub destination: Option<&'a str>,
    /// The tracked origin of a command that is not URL-bearing.
    pub site: Option<&'a str>,
    /// The page load sends a form (`params.method` is not `GET`), so it acts on its destination.
    pub sends_form: bool,
}

/// Session facts the relay passes in.
#[derive(Debug, Clone, Copy, Default)]
pub struct RelayContext<'a> {
    /// SHA-256 of the relay listener's session reference.
    pub session_ref_digest: Option<&'a str>,
    /// Guard's own origins, `scheme://host:port`.
    pub guard_origins: &'a [&'a str],
}

/// What the decision may do with a relayed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayVerdict {
    /// Guard's own pages. Never forwarded and never offered for approval.
    Block { reason: String },
    /// Forwarded only under a grant that covers it or an approval. `site_grantable` is true when
    /// a `session-site` grant on `action.target.origin` may cover it.
    Review {
        reason: String,
        site_grantable: bool,
    },
}

/// The action for one relayed command. The target is the command's destination or tracked site,
/// never a URL the relay did not bound.
pub fn relay_action(command: &RelayCommand<'_>, context: &RelayContext<'_>) -> BrowserActionV2 {
    let driver = relay_driver();
    let tool = driver.tools.get(RELAY_TOOL);
    let matched = BrowserDriverMatch {
        driver: &driver,
        kind: BrowserDriverMatchKind::ToolNamespace,
        tool_name: RELAY_TOOL,
        tool,
    };
    let mut params = Map::new();
    if let (true, Some(url)) = (command.url_bearing, command.destination) {
        params.insert("url".to_owned(), Value::String(url.to_owned()));
    }
    if command.sends_form {
        params.insert("method".to_owned(), Value::String("POST".to_owned()));
    }
    let mut arguments = Map::new();
    arguments.insert(
        "method".to_owned(),
        Value::String(command.method.to_owned()),
    );
    arguments.insert("params".to_owned(), Value::Object(params));
    let projection = BrowserProjectionContext {
        harness: RELAY_HARNESS,
        session_ref_digest: context.session_ref_digest,
        profile_mode: Some(BrowserProfileModeV1::RemoteDebugging),
        guard_origins: context.guard_origins,
        screened_surfaces: &[],
    };
    let BrowserProjection::Classified(action) =
        project_browser_action(&matched, &arguments, &projection)
    else {
        unreachable!("the relay driver lists its one passthrough tool");
    };
    let mut action = *action;
    action.target = relay_target(command, context.guard_origins);
    action
}

/// The verdict on a relayed command's action.
pub fn relay_verdict(action: &BrowserActionV2) -> RelayVerdict {
    let method = action
        .cdp
        .as_ref()
        .map(|cdp| format!("{}.{}", cdp.domain, cdp.method))
        .unwrap_or_else(|| action.operation.clone());
    if action.target.is_guard_origin {
        return RelayVerdict::Block {
            reason: format!("{method} on a Guard page is blocked"),
        };
    }
    if action.target.origin.is_none() {
        return RelayVerdict::Review {
            reason: format!("{method} has no known site"),
            site_grantable: false,
        };
    }
    let routine = matches!(
        action.intent,
        BrowserIntentV1::Navigation | BrowserIntentV1::Inspect
    );
    RelayVerdict::Review {
        reason: format!("{method} needs review"),
        site_grantable: routine && action.sensitive_surface_flags.is_empty(),
    }
}

fn relay_target(command: &RelayCommand<'_>, guard_origins: &[&str]) -> BrowserTargetV2 {
    let url = if command.url_bearing {
        command.destination
    } else {
        command.site
    };
    let Some(url) = url else {
        return empty_target();
    };
    let mut target = browser_target(url, guard_origins);
    if target.origin.is_some() && is_guard_origin(url) {
        target.is_guard_origin = true;
    }
    target
}

fn relay_driver() -> CompiledBrowserDriverV1 {
    let mut tools = BTreeMap::new();
    tools.insert(
        RELAY_TOOL.to_owned(),
        CompiledBrowserToolV1::CdpPassthrough {
            method: vec!["method".to_owned()],
            params: vec!["params".to_owned()],
        },
    );
    CompiledBrowserDriverV1 {
        id: RELAY_DRIVER_ID.to_owned(),
        name: "HOL Guard protocol relay".to_owned(),
        publisher_name: "HOL Guard".to_owned(),
        publisher_verified: false,
        trust_class: BrowserDriverTrustClassV1::Unprofiled,
        matches: CompiledBrowserDriverMatchV1::default(),
        profile_mode_default: BrowserProfileModeV1::RemoteDebugging,
        profile_flags: CompiledBrowserProfileFlagsV1::default(),
        tools,
        volatile_fields: Vec::new(),
        page_probe: None,
        cloud_provider: None,
    }
}

#[cfg(test)]
#[path = "browser_relay_action_tests.rs"]
mod tests;
