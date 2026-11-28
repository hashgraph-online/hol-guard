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
//! The origin is read from the call's `target_origin`, and the group is the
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
/// looked up under, with its host: userinfo dropped, the host lowercased with
/// any trailing dot trimmed, and the scheme's default port dropped, so every
/// way of writing one origin names one selector. Percent escapes in the host
/// are decoded, as a browser does. None for any other shape.
fn canonical_origin(origin: &str) -> Option<(String, String)> {
    let (scheme, rest) = origin.split_once("://")?;
    let default_port = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', ' ', '\\']) {
        return None;
    }
    let host_port = rest.rsplit('@').next()?;
    let (host, port) = match host_port.strip_prefix('[') {
        Some(inner) => {
            let end = inner.find(']')?;
            let after = &inner[end + 1..];
            let port = if after.is_empty() {
                ""
            } else {
                after.strip_prefix(':')?
            };
            (&host_port[..end + 2], port)
        }
        None => host_port.split_once(':').unwrap_or((host_port, "")),
    };
    let bracketed = host.starts_with('[');
    let decoded = if bracketed {
        host.to_owned()
    } else {
        percent_decoded_host(host)?
    };
    let host = decoded.trim_end_matches('.');
    if host.is_empty() || (!bracketed && host.contains(['%', ':', '@'])) {
        return None;
    }
    let port = match port {
        "" => None,
        digits if digits.bytes().all(|byte| byte.is_ascii_digit()) => {
            Some(digits.parse::<u16>().ok()?).filter(|port| *port != default_port)
        }
        _ => return None,
    };
    let origin = match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    Some((origin, host.to_owned()))
}

/// The host with its percent escapes decoded, as a browser reads it, and
/// lowercased. None when an escape is malformed or decodes to anything but a
/// printable ASCII byte.
fn percent_decoded_host(host: &str) -> Option<String> {
    let bytes = host.as_bytes();
    let mut decoded = String::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = if bytes[index] == b'%' {
            let pair = host.get(index + 1..index + 3)?;
            index += 3;
            u8::from_str_radix(pair, 16).ok()?
        } else {
            index += 1;
            bytes[index - 1]
        };
        if !byte.is_ascii_graphic() {
            return None;
        }
        decoded.push(char::from(byte.to_ascii_lowercase()));
    }
    Some(decoded)
}

/// The host of a canonical origin.
fn origin_host(origin: &str) -> Option<String> {
    canonical_origin(origin).map(|(_, host)| host)
}

/// The deny scope of a call's target origin.
pub(crate) fn deny_scope(target_origin: Option<&str>) -> Option<DenyScope> {
    let written = python_strip(target_origin?).to_ascii_lowercase();
    if written.len() > MAX_ORIGIN_CHARS || !written.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let (origin, host) = canonical_origin(&written)?;
    let group =
        guard_command::public_suffix::registrable_domain(&host).unwrap_or_else(|| host.clone());
    Some(DenyScope { origin, group })
}

fn filed_scope(filed: &Value) -> Option<DenyScope> {
    deny_scope(filed.as_object()?.get("target_origin")?.as_str())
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
        let digest = |text: &str| guard_policy_snapshot::digest_bytes(text.as_bytes());
        match target {
            "deny-site" => Some(format!("{SELECTOR_PREFIX}:site:{}", digest(&self.origin))),
            "deny-site-group" => Some(format!("{SELECTOR_PREFIX}:group:{}", digest(&self.group))),
            _ => None,
        }
    }
}

/// The selectors a live call is checked against, the site before its group.
pub(crate) fn deny_selectors(target_origin: Option<&str>) -> Vec<String> {
    let Some(scope) = deny_scope(target_origin) else {
        return Vec::new();
    };
    DENY_TARGETS
        .into_iter()
        .filter_map(|target| scope.selector(target))
        .collect()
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
