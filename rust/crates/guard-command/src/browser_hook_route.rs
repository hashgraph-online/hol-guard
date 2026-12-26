//! Which browser route a hook payload came by, for the count the status page shows.
//!
//! It decides nothing, so it sits apart from the module that does.

use crate::benign_request_api::ovalue_from_json;
use crate::browser_hook_mcp::{hook_browser_mcp_call, named};
use crate::browser_mcp_intent::is_browser_server;
use guard_hook_payload::hook_adapter_prepare_cline::prepare_cline;
use guard_hook_payload::hook_adapter_value::OValue;
use serde_json::Value;

/// The server and tool of the browser call in this payload, to count it. Unlike
/// [`hook_browser_mcp_call`] it reads Cline's own shape too, so it decides nothing.
pub fn hook_browser_route(harness: &str, payload: &Value) -> Option<(String, String)> {
    let artifact = if harness == "cline" {
        let OValue::Map(payload) = ovalue_from_json(payload) else {
            return None;
        };
        let prepared = prepare_cline(&payload).ok()?;
        let part = |key| match prepared.get(key) {
            Some(OValue::Str(name)) if !name.is_empty() => Some(name.as_str()),
            _ => None,
        };
        let artifact = named(part("mcp_server")?, part("mcp_tool")?);
        is_browser_server(&artifact).then_some(artifact)?
    } else {
        hook_browser_mcp_call(harness, payload)?.artifact
    };
    let server = artifact.metadata.get("server_name")?.as_str()?.to_owned();
    Some((server, artifact.command?))
}
