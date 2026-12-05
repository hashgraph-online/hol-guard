//! Site deny memory for browser drivers (BP-T064, PRD 5.5).
//!
//! "Block on this site" saves a block the user chose for every browser call on
//! one origin, or on every origin of its site group, whichever driver or tool
//! makes it. It is filed as a block decision under its own selector, so no
//! allow ever reads it as a grant:
//!
//! | target            | selector                                  |
//! | ----------------- | ----------------------------------------- |
//! | `deny-site`       | `browser-deny:v1:site:<origin_digest>`    |
//! | `deny-site-group` | `browser-deny:v1:group:<group_digest>`    |
//!
//! The origin is read from the call's `target_origin` or, when that names no
//! site, from the origin a browser loads its `target_url` from, and the group is the
//! origin host's registrable domain from the pinned public-suffix snapshot, so
//! the card and the live lookup derive the same digest. A call without a web
//! origin offers no deny and matches none.
//!
//! Durations are `session` and `always`. Until session-end expiry lands with
//! BP-T040, a `session` deny is bounded by the longest timed grant duration;
//! `always` keeps the block until the user removes it.

use serde_json::{json, Map, Value};

use crate::browser_site_grant::{SESSION_BOUND_SECONDS, SESSION_DURATION};
use crate::context_digest::python_strip;

const SELECTOR_PREFIX: &str = "browser-deny:v1";
pub(crate) const DENY_TARGETS: [&str; 2] = ["deny-site", "deny-site-group"];
const ALWAYS_DURATION: &str = "always";
const DURATIONS: [&str; 2] = [SESSION_DURATION, ALWAYS_DURATION];
const MAX_ORIGIN_CHARS: usize = 512;
/// The source the policy flow names when a site deny blocks a call.
pub(crate) const SITE_DENY_SOURCE: &str = "browser-site-deny";
/// What the agent is told when a site deny blocks a call.
pub(crate) const SITE_DENY_SUMMARY: &str =
    "Blocked on this site by you. Guard will not run browser \
actions here until the block is removed in Guard settings. Do not retry.";

/// One web origin and its site group, as a site deny names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DenyScope {
    pub origin: String,
    pub group: String,
}

/// The one spelling of an `http` or `https` origin a site deny is filed and
/// looked up under, with its host. The origin is parsed the way a browser
/// parses it (the WHATWG URL standard): userinfo dropped, a backslash ends
/// the host, percent escapes decoded, the host IDNA-mapped to ASCII and
/// lowercased, numeric IPv4 spellings normalized, and the scheme's default
/// port dropped. A trailing dot is trimmed. So every spelling a browser loads
/// from one origin names one selector. None for any other shape.
fn canonical_origin(origin: &str) -> Option<(String, String)> {
    let (scheme, _) = origin.split_once("://")?;
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let parsed = url::Url::parse(origin).ok()?;
    let host = match parsed.host()? {
        url::Host::Domain(domain) => domain.trim_end_matches('.').to_owned(),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Ipv6(address) => format!("[{address}]"),
    };
    if host.is_empty() {
        return None;
    }
    let origin = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    Some((origin, host))
}

/// The host of a canonical origin.
fn origin_host(origin: &str) -> Option<String> {
    canonical_origin(origin).map(|(_, host)| host)
}

/// The deny scope of a call's target origin.
pub(crate) fn deny_scope(target_origin: Option<&str>) -> Option<DenyScope> {
    let written = python_strip(target_origin?).to_ascii_lowercase();
    // The bound applies to the canonical origin, never the written one:
    // padding a browser drops (userinfo, trailing dots, escapes) must not
    // turn a blocked origin into one that names no site.
    let (origin, host) = canonical_origin(&written)?;
    if origin.len() > MAX_ORIGIN_CHARS {
        return None;
    }
    let group =
        guard_command::public_suffix::registrable_domain(&host).unwrap_or_else(|| host.clone());
    Some(DenyScope { origin, group })
}

/// The deny scope of a call: its origin or, when the written origin names no
/// site, the origin a browser loads its target URL from. Filing and live
/// lookup both read it, so a card's deny and the call's check name one site.
fn call_scope(target_origin: Option<&str>, target_url: Option<&str>) -> Option<DenyScope> {
    deny_scope(target_origin).or_else(|| deny_scope(target_url.and_then(loaded_origin).as_deref()))
}

fn filed_scope(filed: &Value) -> Option<DenyScope> {
    let filed = filed.as_object()?;
    let text = |key: &str| filed.get(key).and_then(Value::as_str);
    call_scope(text("target_origin"), text("target_url"))
}

impl DenyScope {
    fn host(&self) -> String {
        origin_host(&self.origin).unwrap_or_default()
    }

    /// The targets this scope offers; the group only when it is wider than the host.
    fn targets(&self) -> Vec<&'static str> {
        let wider = self.group != self.host();
        DENY_TARGETS
            .into_iter()
            .filter(|target| wider || *target == "deny-site")
            .collect()
    }

    fn selector(&self, target: &str) -> Option<String> {
        match target {
            "deny-site" => Some(origin_deny_selector(&self.origin)),
            "deny-site-group" => Some(group_deny_selector(&self.group)),
            _ => None,
        }
    }
}

/// The `deny-site` selector of one canonical origin.
pub(crate) fn origin_deny_selector(origin: &str) -> String {
    let digest = guard_policy_snapshot::digest_bytes(origin.as_bytes());
    format!("{SELECTOR_PREFIX}:site:{digest}")
}

/// The `deny-site-group` selector of one site group.
pub(crate) fn group_deny_selector(group: &str) -> String {
    let digest = guard_policy_snapshot::digest_bytes(group.as_bytes());
    format!("{SELECTOR_PREFIX}:group:{digest}")
}

/// The selectors one scope is checked against, the site before its group.
fn scope_selectors(scope: Option<DenyScope>) -> Vec<String> {
    let Some(scope) = scope else {
        return Vec::new();
    };
    DENY_TARGETS
        .into_iter()
        .filter_map(|target| scope.selector(target))
        .collect()
}

/// The selectors of a written origin alone, the site before its group.
#[cfg(test)]
pub(crate) fn deny_selectors(target_origin: Option<&str>) -> Vec<String> {
    scope_selectors(deny_scope(target_origin))
}

/// The origin a browser loads a target URL from, parsed the WHATWG way. A
/// browser reads `https:host`, `https:/host` and `https:\host` as
/// `https://host/`, though the intent's own split finds no origin in them.
fn loaded_origin(target_url: &str) -> Option<String> {
    let parsed = url::Url::parse(python_strip(target_url)).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed.host()?;
    Some(parsed.origin().ascii_serialization())
}

/// The selectors a live call is checked against: those of its origin or,
/// when the written origin names no site, of the origin a browser loads its
/// target URL from. So no spelling a browser loads escapes a saved block.
pub(crate) fn call_deny_selectors(
    target_origin: Option<&str>,
    target_url: Option<&str>,
) -> Vec<String> {
    scope_selectors(call_scope(target_origin, target_url))
}

/// The "Block on this site" choices for one filed intent, or none when it has
/// no web origin. Offered for every browser review, routine or not: a block
/// only ever tightens.
pub(crate) fn offer(filed: Option<&Value>) -> Option<Value> {
    let scope = filed_scope(filed?)?;
    Some(json!({
        "version": 1,
        "site": scope.origin,
        "site_group": scope.group,
        "allowed_targets": scope.targets(),
        "allowed_durations": DURATIONS,
    }))
}

/// The selector and expiry one deny pick is filed under. The outer error is a
/// malformed request; the inner one is a pick the card does not offer.
pub(crate) fn select(
    filed: Option<&Value>,
    pick: &Map<String, Value>,
) -> Result<Result<Value, &'static str>, &'static str> {
    let Some(Value::String(now)) = pick.get("now") else {
        return Err("native_temporary_mcp_grant_invalid");
    };
    let Some(scope) = filed.and_then(filed_scope) else {
        return Ok(Err("browser_site_deny_unavailable"));
    };
    let target = pick.get("target").and_then(Value::as_str).unwrap_or("");
    if !scope.targets().contains(&target) {
        return Ok(Err("invalid_mcp_grant_target"));
    }
    let duration = pick.get("duration").and_then(Value::as_str).unwrap_or("");
    let expires_at = match duration {
        SESSION_DURATION => {
            match crate::guard_store_json::add_seconds_utc_isoformat(
                now,
                SESSION_BOUND_SECONDS * 1_000_000,
            ) {
                Some(at) => Value::String(at),
                None => return Ok(Err("invalid_mcp_grant_timestamp")),
            }
        }
        ALWAYS_DURATION => Value::Null,
        _ => return Ok(Err("invalid_mcp_grant_duration")),
    };
    let Some(artifact_id) = scope.selector(target) else {
        return Ok(Err("invalid_mcp_grant_target"));
    };
    Ok(Ok(json!({
        "target": target,
        "duration": duration,
        "expires_at": expires_at,
        "artifact_id": artifact_id,
    })))
}

#[cfg(test)]
#[path = "browser_site_deny_tests.rs"]
mod tests;
