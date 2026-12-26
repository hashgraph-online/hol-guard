//! The effect class a remote MCP `tools/call` reaches (GSB-T105).
//!
//! The decision payload names the class beside the action. The class comes
//! from the shipped cloud action packs (`guard_command::mcp_effect`); a remote
//! tool no pack names is `unknown`. The label never changes the action: an
//! unclassified remote tool keeps the review the policy gave it, bound to the
//! call's exact arguments as before.

use guard_command::cloud_pack_explain::shipped_packs;
use guard_command::mcp_effect::remote_mcp_effect;
use guard_contracts::McpToolPolicySubjectV1;
use serde_json::Value;

/// The class of the call `subject` describes, or `None` for a server Guard
/// launches as a local process.
pub(crate) fn effect_class(subject: &McpToolPolicySubjectV1) -> Option<&'static str> {
    let extension = subject.extension.as_ref()?;
    let recorded = extension
        .server_identity
        .as_ref()
        .and_then(|identity| identity.get("command"))
        .and_then(Value::as_str);
    let url = recorded.or(extension.server.command.as_deref())?;
    let tool = extension
        .contributed_tool_name
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or(&extension.tool_name);
    remote_mcp_effect(shipped_packs(), url.trim(), tool.trim())
}

#[cfg(test)]
#[path = "mcp_tool_policy_effect_tests.rs"]
pub(crate) mod tests;
