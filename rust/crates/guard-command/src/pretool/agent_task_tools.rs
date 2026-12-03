//! The task board Claude Code and Qoder keep for a session.
//!
//! `TaskCreate`, `TaskUpdate`, `TaskList` and `TaskGet` only add, change and
//! read entries on the host's own list of steps. Every field is display text,
//! a task id or a status, so none names a command, path, URL or package.

use serde_json::{Map, Value};

use super::{bounded_task_id, bounded_text, short_text};

/// `None` when the tool is not one of the task board tools.
pub(super) fn bounded_task_tool(
    input: &Map<String, Value>,
    tool_name: Option<&str>,
) -> Option<bool> {
    let bounded = match tool_name? {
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

#[cfg(test)]
#[path = "qoder_session_tools_tests.rs"]
mod qoder_session_tests;
