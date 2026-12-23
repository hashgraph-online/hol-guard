//! Qoder's own goal and MCP discovery tools.
//!
//! `GetGoal`, `CreateGoal` and `UpdateGoal` read and set the session's goal:
//! an objective, a turn budget and a status the host stores for the model.
//! `mcp_list` and `mcp_get` look up the configured MCP tools and return
//! their names, descriptions and input schemas. None of them runs a tool,
//! reads a file or reaches the network. Qoder reserves the two MCP names, so
//! no configured server can expose a tool under them. `mcp_call`, which runs
//! an MCP tool, is not one of these and keeps the MCP review.

use serde_json::{Map, Value};

use super::super::{bounded_text, short_text};

pub(super) fn qoder_tool(tool_name: Option<&str>) -> bool {
    matches!(
        tool_name,
        Some("GetGoal" | "CreateGoal" | "UpdateGoal" | "mcp_list" | "mcp_get")
    )
}

/// `None` when the tool is not one of Qoder's goal or discovery tools.
pub(super) fn bounded_qoder_tool(input: &Map<String, Value>, tool_name: &str) -> Option<bool> {
    let bounded = match tool_name {
        "GetGoal" => input.is_empty(),
        "CreateGoal" => {
            bounded_text(input.get("objective"), 4096)
                && input.iter().all(|(key, value)| match key.as_str() {
                    "objective" => true,
                    "max_turns" => positive_count(value),
                    _ => false,
                })
        }
        "UpdateGoal" => {
            input.keys().all(|key| key == "status")
                && matches!(
                    input.get("status").and_then(Value::as_str),
                    Some("complete" | "blocked")
                )
        }
        "mcp_list" => input.iter().all(|(key, value)| match key.as_str() {
            "keyword" | "server" => short_text(value, 512),
            "limit" => positive_count(value),
            "includeDescription" => value.is_boolean(),
            _ => false,
        }),
        "mcp_get" => {
            input.keys().all(|key| key == "toolName")
                && input
                    .get("toolName")
                    .and_then(Value::as_str)
                    .is_some_and(|name| !name.is_empty() && name.len() <= 512)
        }
        _ => return None,
    };
    Some(bounded)
}

fn positive_count(value: &Value) -> bool {
    value
        .as_u64()
        .is_some_and(|count| (1..=100_000).contains(&count))
}
