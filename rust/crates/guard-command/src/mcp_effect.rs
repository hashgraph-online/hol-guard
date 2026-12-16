//! The effect class of a remote MCP `tools/call` (GSB-T105).
//!
//! A remote tool takes its class from the cloud action packs: a pack that
//! lists the server's host and names the tool in a `remote-mcp` action gives
//! the call that action's fact class. A read is `mcp.tool.read`; every other
//! class is `mcp.tool.held`. A remote tool no pack names is `unknown`, which
//! is held and bound to the call's exact arguments, as every unrecognised
//! remote tool already is. A call to a server that is not remote has no
//! crossing and so no class here.
//!
//! The class is a label. It never relaxes the tool-policy decision: a review
//! or block the decision reached stays as it is.

use guard_contracts::ActionClassV2;

use crate::cloud_pack::{CloudActionPack, Executor};
use crate::contributed_mcp_url::remote_mcp_endpoint_identity;

/// A remote tool a pack names as a read.
pub const MCP_TOOL_READ: &str = "mcp.tool.read";
/// A remote tool a pack names as anything but a read.
pub const MCP_TOOL_HELD: &str = "mcp.tool.held";
/// A remote tool no pack names.
pub const MCP_TOOL_UNKNOWN: &str = "unknown";

/// The class of `tool` on the server at `url`, or `None` when `url` is not an
/// HTTP URL (a server Guard launches as a local process). An HTTP URL that is
/// not a plain HTTPS endpoint on the public internet (plain HTTP, a port, a
/// private address) is `unknown`: no pack can vouch for it.
pub fn remote_mcp_effect(packs: &[CloudActionPack], url: &str, tool: &str) -> Option<&'static str> {
    if !is_http_url(url) {
        return None;
    }
    let Some(endpoint) = remote_mcp_endpoint_identity(url) else {
        return Some(MCP_TOOL_UNKNOWN);
    };
    let Some(host) = endpoint_host(&endpoint) else {
        return Some(MCP_TOOL_UNKNOWN);
    };
    let mut class = None;
    for pack in packs.iter().filter(|pack| serves(pack, host)) {
        for action in &pack.actions {
            let Executor::RemoteMcp { tool: named } = &action.executor else {
                continue;
            };
            if named != tool {
                continue;
            }
            if action.facts.class != ActionClassV2::Read {
                // The strictest class wins: one pack calling it a write holds it.
                return Some(MCP_TOOL_HELD);
            }
            class = Some(MCP_TOOL_READ);
        }
    }
    Some(class.unwrap_or(MCP_TOOL_UNKNOWN))
}

fn is_http_url(url: &str) -> bool {
    let scheme = url.split_once("://").map(|(scheme, _)| scheme);
    scheme.is_some_and(|scheme| {
        scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
    })
}

/// The lowercased host of a normalised `https://host/path` endpoint.
fn endpoint_host(endpoint: &str) -> Option<&str> {
    let rest = endpoint.strip_prefix("https://")?;
    let host = rest.split(['/', '?']).next()?;
    (!host.is_empty()).then_some(host)
}

/// Whether `pack` lists `host`. A pack host may begin with one `{label}.`
/// that stands for exactly one DNS label.
fn serves(pack: &CloudActionPack, host: &str) -> bool {
    pack.hosts.iter().any(|pattern| {
        let pattern = pattern.to_ascii_lowercase();
        match pattern
            .strip_prefix('{')
            .and_then(|rest| rest.split_once("}."))
        {
            Some((_, suffix)) => host
                .split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
            None => pattern == host,
        }
    })
}

#[cfg(test)]
#[path = "mcp_effect_tests.rs"]
mod tests;
