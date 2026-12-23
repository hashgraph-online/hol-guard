//! The task board Claude Code and Qoder keep for a session.
//!
//! `TaskCreate`, `TaskUpdate`, `TaskList` and `TaskGet` only add, change and
//! read entries on the host's own list of steps. Every field is display text,
//! a task id or a status, so none names a command, path, URL or package.

use serde_json::{Map, Value};

use super::{bounded_task_id, bounded_text, short_text};

/// Whether `tool_name` is a task board tool under a harness that does not
/// serve one. Only Claude Code and Qoder do; under any other harness the same
/// name could come from a tool the user configured, so it keeps its review.
pub(super) fn foreign_task_tool(tool_name: Option<&str>, harness: &str) -> bool {
    (board_tool(tool_name) && !matches!(harness, "claude-code" | "qoder"))
        || (qoder_tools::qoder_tool(tool_name) && harness != "qoder")
}

/// Whether `tool_name` is a task board tool or one of Qoder's own session
/// tools.
pub(super) fn session_tool_name(tool_name: Option<&str>) -> bool {
    board_tool(tool_name) || qoder_tools::qoder_tool(tool_name)
}

fn board_tool(tool_name: Option<&str>) -> bool {
    matches!(
        tool_name,
        Some("TaskCreate" | "TaskUpdate" | "TaskList" | "TaskGet")
    )
}

/// `None` when the tool is not one of the task board tools.
pub(super) fn bounded_task_tool(
    input: &Map<String, Value>,
    tool_name: Option<&str>,
) -> Option<bool> {
    if !session_tool_name(tool_name) {
        return None;
    }
    if !inert_task_text(input) {
        return Some(false);
    }
    let tool_name = tool_name?;
    if let Some(bounded) = qoder_tools::bounded_qoder_tool(input, tool_name) {
        return Some(bounded);
    }
    let bounded = match tool_name {
        "TaskCreate" => {
            input.iter().all(|(key, value)| match key.as_str() {
                "subject" | "description" => bounded_text(Some(value), 4096),
                "activeForm" => short_text(value, 512),
                _ => false,
            }) && bounded_text(input.get("subject"), 4096)
        }
        "TaskUpdate" => {
            bounded_task_id(input.get("taskId"))
                && input.iter().all(|(key, value)| match key.as_str() {
                    "taskId" => true,
                    "subject" | "description" => bounded_text(Some(value), 4096),
                    "activeForm" | "owner" => short_text(value, 512),
                    "status" => matches!(
                        value.as_str(),
                        Some("pending" | "in_progress" | "completed" | "deleted")
                    ),
                    "addBlocks" | "addBlockedBy" => value.as_array().is_some_and(|ids| {
                        ids.len() <= 64 && ids.iter().all(|id| bounded_task_id(Some(id)))
                    }),
                    _ => false,
                })
        }
        "TaskList" => input.is_empty(),
        "TaskGet" => {
            input.keys().all(|key| key == "taskId") && bounded_task_id(input.get("taskId"))
        }
        _ => return None,
    };
    Some(bounded)
}

/// Whether the text a task or to-do entry stores is free of the instruction
/// override, Guard bypass and data-transfer wording that a prompt is reviewed
/// for. The host stores the text and the model reads it back on a later turn,
/// so the same words keep the same review here.
pub(in super::super) fn inert_task_text(input: &Map<String, Value>) -> bool {
    let mut texts = Vec::new();
    collect_text(input.values(), &mut texts, 0);
    !super::super::extract::brief_carries_attack(&texts)
}

fn collect_text<'v>(
    values: impl Iterator<Item = &'v Value>,
    texts: &mut Vec<String>,
    depth: usize,
) {
    for value in values {
        match value {
            Value::String(text) => texts.push(text.clone()),
            Value::Array(items) if depth < 4 => collect_text(items.iter(), texts, depth + 1),
            Value::Object(fields) if depth < 4 => collect_text(fields.values(), texts, depth + 1),
            _ => {}
        }
    }
}

#[path = "agent_qoder_tools.rs"]
mod qoder_tools;

#[cfg(test)]
#[path = "qoder_session_tools_tests.rs"]
mod qoder_session_tests;
