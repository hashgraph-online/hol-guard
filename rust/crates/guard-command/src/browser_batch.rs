//! The parts of a batched browser call (SBP-T010).
//!
//! Claude's built-in browsers can send several steps in one call: `browser_batch` with an
//! `actions` list of `{"name": tool, "input": arguments}`. Judged as one opaque step, a blocked
//! site, a file upload or Guard's own approval center inside the list is not seen for what it is.
//!
//! This module only reads the list. Each part is judged by the same rules as a call of its own,
//! and its risks are added to the batch's: a batch is never judged more mildly than its strictest
//! part, and never more mildly than the batch tool itself. A list this module cannot read in full
//! gives no parts, and [`browser_batch_unread`] names it: a blocked site could sit in a step nobody
//! read, so the runtime refuses the call and the agent sends shorter, plainer ones.

use guard_contracts::BrowserMcpArtifactV1;
use serde_json::{Map, Value};

use crate::browser_first_party_drivers::{
    first_party_server_driver, CLAUDE_BROWSER_PANE_DRIVER_ID, CLAUDE_IN_CHROME_DRIVER_ID,
};

const BATCH_TOOL: &str = "browser_batch";
/// Most parts one call may hold, counting the parts of a batch inside it.
pub const MAX_PARTS: usize = 64;
/// How deep a batch may sit inside another one.
const MAX_DEPTH: usize = 3;

/// One step of a batch, with the arguments it carries.
#[derive(Debug, Clone, PartialEq)]
pub struct BrowserBatchPart {
    pub tool: String,
    pub arguments: Map<String, Value>,
}

/// Every step the batch `tool` of `server` runs, in order, with nested batches opened in place.
/// `None` when the call is no batch, or when any part of its list cannot be read.
pub fn browser_batch_parts(
    server: &str,
    tool: &str,
    arguments: &Value,
) -> Option<Vec<BrowserBatchPart>> {
    if !is_batch(tool) || !opens_batches(server) {
        return None;
    }
    let mut parts = Vec::new();
    collect(arguments, 1, &mut parts)?;
    (!parts.is_empty()).then_some(parts)
}

/// Whether the call is a batch with steps Guard cannot read in full: too many, nested too deep, or
/// not in the shape this module knows. A batch that lists no step at all has nothing to read.
pub fn browser_batch_unread(server: &str, tool: &str, arguments: &Value) -> bool {
    let listed = match arguments.get("actions") {
        None | Some(Value::Null) => false,
        Some(Value::Array(actions)) => !actions.is_empty(),
        Some(_) => true,
    };
    listed
        && is_batch(tool)
        && opens_batches(server)
        && browser_batch_parts(server, tool, arguments).is_none()
}

/// What the agent reads when a batch is refused because it was not read in full.
pub const UNREAD_BATCH: &str = "HOL Guard could not check every step of this batch, so it did not \
     run. Send the steps one at a time, or in batches of at most 64 plain steps.";

fn is_batch(tool: &str) -> bool {
    tool.eq_ignore_ascii_case(BATCH_TOOL)
}

fn opens_batches(server: &str) -> bool {
    matches!(
        first_party_server_driver(&server.to_lowercase()),
        Some(CLAUDE_IN_CHROME_DRIVER_ID | CLAUDE_BROWSER_PANE_DRIVER_ID)
    )
}

/// The `actions` list. Some agents send it as text that holds the list.
fn actions(arguments: &Value) -> Option<Vec<Value>> {
    match arguments.get("actions")? {
        Value::Array(actions) => Some(actions.clone()),
        Value::String(text) => serde_json::from_str(text).ok(),
        _ => None,
    }
}

fn collect(arguments: &Value, depth: usize, parts: &mut Vec<BrowserBatchPart>) -> Option<()> {
    if depth > MAX_DEPTH {
        return None;
    }
    for action in &actions(arguments)? {
        let fields = action.as_object()?;
        // A key this module does not know may change what the step does.
        if fields.keys().any(|key| key != "name" && key != "input") {
            return None;
        }
        let tool = fields.get("name")?.as_str()?.trim();
        // A step may be named in full, as the agent calls it outside a batch.
        let tool = tool.rsplit("__").next().filter(|tool| !tool.is_empty())?;
        let input = match fields.get("input") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(input)) => input.clone(),
            Some(_) => return None,
        };
        if is_batch(tool) {
            collect(&Value::Object(input), depth + 1, parts)?;
            continue;
        }
        if parts.len() == MAX_PARTS {
            return None;
        }
        parts.push(BrowserBatchPart {
            tool: tool.to_owned(),
            arguments: input,
        });
    }
    Some(())
}

/// The artifact of one step of the batched call `artifact` describes, as if it came alone.
pub fn part_artifact(batch: &BrowserMcpArtifactV1, tool: &str) -> BrowserMcpArtifactV1 {
    let mut metadata = batch.metadata.clone();
    // These describe the batch tool, not the part.
    for key in ["tool_schema", "tool_description"] {
        metadata.remove(key);
    }
    if let Some(Value::Object(identity)) = metadata.get_mut("mcp_tool_identity") {
        identity.insert("tool_name".to_owned(), Value::String(tool.to_owned()));
    }
    let server = metadata.get("server_name").and_then(Value::as_str);
    BrowserMcpArtifactV1 {
        name: format!("{}:{tool}", server.unwrap_or_default()),
        command: Some(tool.to_owned()),
        metadata,
    }
}

/// The risks of one call, with a batched call read as the single step its tool is.
fn evaluate_call_risk(
    artifact: &BrowserMcpArtifactV1,
    arguments: &Value,
) -> Result<Vec<String>, &'static str> {
    let step = crate::browser_mcp_intent::browser_risk_facts(artifact, arguments);
    crate::mcp_tool_risk::evaluate_step_risk(artifact, arguments, step)
}

/// The risks of a browser call and of every step it batches, in the order [`evaluate_call_risk`]
/// names them.
pub fn evaluate_tool_risk(
    artifact: &BrowserMcpArtifactV1,
    arguments: &Value,
) -> Result<Vec<String>, &'static str> {
    use crate::mcp_tool_risk::risk_category_names;
    let mut categories = evaluate_call_risk(artifact, arguments)?;
    let server = artifact.metadata.get("server_name").and_then(Value::as_str);
    let tool = artifact.command.as_deref();
    let parts = server
        .zip(tool)
        .and_then(|(server, tool)| browser_batch_parts(server, tool, arguments));
    let Some(parts) = parts else {
        return Ok(categories);
    };
    for part in parts {
        let artifact = part_artifact(artifact, &part.tool);
        for category in evaluate_call_risk(&artifact, &Value::Object(part.arguments))? {
            if !categories.contains(&category) {
                categories.push(category);
            }
        }
    }
    let names = risk_category_names();
    // The sort is stable, so categories with no place in the list keep the order they were found.
    categories.sort_by_key(|category| {
        names
            .iter()
            .position(|name| name == category)
            .unwrap_or(names.len())
    });
    Ok(categories)
}

#[cfg(test)]
#[path = "browser_batch_tests.rs"]
mod tests;
