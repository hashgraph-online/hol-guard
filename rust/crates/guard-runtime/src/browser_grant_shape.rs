//! What a browser grant or site deny selector names (BP-T073).
//!
//! `browser_site_grant.rs`, `browser_site_deny.rs` and
//! `mcp_tool_policy_grants.rs` own the shapes; this only reads them back for
//! the browser routes' lists.

use crate::browser_own_gate::{GATE_ALWAYS_TARGET, GATE_SESSION_TARGET};

pub(crate) const SITE_GRANT_PREFIX: &str = "browser-grant:v2:";
pub(crate) const MCP_GRANT_PREFIX: &str = "mcp-temporary-grant:v1:";
pub(crate) const SITE_DENY_PREFIX: &str = "browser-deny:v1:";

/// What a selector names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantShape<'a> {
    pub target: &'static str,
    pub driver_identity_hash: Option<&'a str>,
    pub server_identity_hash: Option<&'a str>,
    pub origin_digest: Option<&'a str>,
    pub group_digest: Option<&'a str>,
    pub category: Option<&'a str>,
    pub verb: Option<&'a str>,
    pub profile_mode: Option<&'a str>,
}

/// The target and scope a selector names; target `unknown` when the shape is
/// not one Guard files.
pub fn grant_shape(artifact_id: &str) -> GrantShape<'_> {
    let unknown = GrantShape {
        target: "unknown",
        ..GrantShape::default()
    };
    if let Some(rest) = artifact_id.strip_prefix(SITE_GRANT_PREFIX) {
        return site_grant_shape(rest).unwrap_or(unknown);
    }
    if let Some(rest) = artifact_id.strip_prefix(SITE_DENY_PREFIX) {
        return match rest.split(':').collect::<Vec<_>>().as_slice() {
            ["site", origin] => GrantShape {
                target: "deny-site",
                origin_digest: Some(origin),
                ..GrantShape::default()
            },
            ["group", group] => GrantShape {
                target: "deny-site-group",
                group_digest: Some(group),
                ..GrantShape::default()
            },
            _ => unknown,
        };
    }
    let Some(rest) = artifact_id.strip_prefix(MCP_GRANT_PREFIX) else {
        return unknown;
    };
    match rest.split(':').collect::<Vec<_>>().as_slice() {
        ["exact", _] => GrantShape {
            target: "exact",
            ..GrantShape::default()
        },
        [server, "category", category] => GrantShape {
            target: "category",
            server_identity_hash: Some(server),
            category: Some(category),
            ..GrantShape::default()
        },
        [server, "server"] => GrantShape {
            target: "server",
            server_identity_hash: Some(server),
            ..GrantShape::default()
        },
        _ => unknown,
    }
}

fn site_grant_shape(rest: &str) -> Option<GrantShape<'_>> {
    let parts: Vec<&str> = rest.split(':').collect();
    let shape = match parts.as_slice() {
        [driver, "site", origin, "category", category, "verb", verb, "profile", mode] => {
            GrantShape {
                target: "site-verb",
                driver_identity_hash: Some(driver),
                origin_digest: Some(origin),
                category: Some(category),
                verb: Some(verb),
                profile_mode: Some(mode),
                ..GrantShape::default()
            }
        }
        [driver, "site", origin, "category", category] => GrantShape {
            target: "site-category",
            driver_identity_hash: Some(driver),
            origin_digest: Some(origin),
            category: Some(category),
            ..GrantShape::default()
        },
        [driver, "site", origin] => GrantShape {
            target: "site",
            driver_identity_hash: Some(driver),
            origin_digest: Some(origin),
            ..GrantShape::default()
        },
        [driver, "group", group] => GrantShape {
            target: "site-group",
            driver_identity_hash: Some(driver),
            group_digest: Some(group),
            ..GrantShape::default()
        },
        [driver, "session", _, "site", origin] => GrantShape {
            target: "session-site",
            driver_identity_hash: Some(driver),
            origin_digest: Some(origin),
            ..GrantShape::default()
        },
        [driver, "session", _, "read", origin] => GrantShape {
            target: "session-site-read",
            driver_identity_hash: Some(driver),
            origin_digest: Some(origin),
            ..GrantShape::default()
        },
        [driver, "session", _, "delegate", origin] => GrantShape {
            target: "session-site-delegate",
            driver_identity_hash: Some(driver),
            origin_digest: Some(origin),
            ..GrantShape::default()
        },
        [driver, "own", "session", _] => GrantShape {
            target: GATE_SESSION_TARGET,
            driver_identity_hash: Some(driver),
            ..GrantShape::default()
        },
        [driver, "own", "always"] => GrantShape {
            target: GATE_ALWAYS_TARGET,
            driver_identity_hash: Some(driver),
            ..GrantShape::default()
        },
        _ => return None,
    };
    Some(shape)
}

#[cfg(test)]
#[path = "browser_grant_shape_tests.rs"]
mod tests;
