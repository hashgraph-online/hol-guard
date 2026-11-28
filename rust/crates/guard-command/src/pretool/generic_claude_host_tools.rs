//! Claude's desktop app gives every Claude Code session a set of tools that
//! run inside the app itself: the task list and turn summary under each
//! reply, chapter marks, panes and split views, the sidebar, the list of
//! other sessions and messages to them, and a read of the terminal panel.
//! They reach the hook as MCP calls (`mcp__ccd_turn__update_plan`), so each
//! one was held as an unreviewed MCP tool, and the agent stalled on the
//! bookkeeping the app asks it to do on every turn.
//!
//! The app marks these servers itself: the hook payload names the server in
//! `mcp_server` with `source: "sdk"`, which only an in-process server the
//! app registered carries. A server a user or project configures reports its
//! own source, so a stdio server that merely borrows the name `ccd_turn`
//! keeps the review.
//!
//! Only the tools listed below are admitted, and only from Claude Code. They
//! show or arrange the app's own windows, read its own state, or update the
//! session's own labels. Tools that run a command (`run_in_terminal`), change
//! a setting or a session's permission mode, delete or stop a session, turn
//! on a connector, merge a pull request automatically, change directory or
//! discard a worktree are not listed and keep the review.
//!
//! Three tools hand text to another agent session: a message, or the brief
//! of a session they start. That text is a prompt, so it is admitted only
//! when none of the prompt detectors flag it, as a subagent brief is.

use super::agent_metadata;
use super::extract::GenericSignals;
use super::result::{generic_action, generic_result};
use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1, PreToolResultV1};
use serde_json::{Map, Value};

pub(super) const REASON_CODE: &str = "native_claude_host_tool";

/// The in-app servers and the tools of each that only show, read or label
/// the app's own state.
const HOST_TOOLS: &[(&str, &[&str])] = &[
    ("ccd_turn", &["update_plan", "wrap_up"]),
    (
        "ccd_session",
        &[
            "mark_chapter",
            "read_widget_context",
            "dismiss_task",
            "list_start_targets",
            "start_session",
            "hand_off_to_session",
        ],
    ),
    (
        "ccd_session_mgmt",
        &[
            "list_sessions",
            "get_session",
            "list_events",
            "get_usage",
            "search_session_transcripts",
            "send_message",
            "set_session_title",
            "archive_session",
            "unarchive_session",
            "set_session_model",
            "set_session_effort",
            "set_session_fast_mode",
            "set_session_output_style",
        ],
    ),
    (
        "ccd_view",
        &[
            "show_pane",
            "close_pane",
            "get_layout",
            "set_transcript_view",
        ],
    ),
    (
        "ccd_window",
        &[
            "open_session_in",
            "close_split",
            "get_window_layout",
            "set_sidebar_collapsed",
        ],
    ),
    (
        "ccd_sidebar",
        &[
            "list_groups",
            "list_sections",
            "create_group",
            "create_section",
            "rename_group",
            "rename_section",
            "move_sessions",
            "set_pinned",
            "set_unread",
            "set_view",
            "mark_completed",
        ],
    ),
    (
        "ccd_pr",
        &["get_status", "bind_pr", "unbind_pr", "set_monitor"],
    ),
    ("ccd_settings", &["get_settings"]),
    (
        "ccd_host",
        &["get_storage_usage", "reveal_path", "request_keep_awake"],
    ),
    ("ccd_directory", &["request_directory"]),
    ("ccd_connectors", &["session_connectors_status"]),
    ("terminal", &["read_terminal", "list_terminal_tabs"]),
];

/// Tools whose text becomes another agent session's prompt.
const PROMPT_FORWARDING: &[&str] = &["send_message", "start_session", "hand_off_to_session"];

/// The largest argument object admitted, serialized.
const MAX_INPUT_BYTES: usize = 65_536;

pub(super) fn evaluate(
    harness: &str,
    event: &str,
    payload: &Value,
    signals: &GenericSignals,
) -> Option<PreToolResultV1> {
    if harness != "claude-code"
        || event != "PreToolUse"
        || signals.command.is_some()
        || signals.package_present
    {
        return None;
    }
    let tool = host_tool(payload)?;
    if PROMPT_FORWARDING.contains(&tool)
        && (signals.prompt_injection_intent
            || signals.exfil_intent
            || signals.destructive_intent
            || signals.guard_bypass_intent
            || signals.sensitive_target)
    {
        return None;
    }
    let operation = if ["list_", "get_", "read_", "search_"]
        .iter()
        .any(|prefix| tool.starts_with(prefix))
        || tool == "session_connectors_status"
    {
        PreToolOperationV1::Read
    } else {
        PreToolOperationV1::Set
    };
    Some(generic_result(
        generic_action(
            harness,
            event,
            PreToolActionTypeV1::McpTool,
            operation,
            true,
            false,
        ),
        "allow",
        REASON_CODE,
        "The Rust authority verified a Claude app tool that only shows, reads or labels the app's own state, served in-process by the app itself.",
    ))
}

/// The tool's name when `payload` is a call of a listed tool on the app's
/// own in-process server, carrying host context and one bounded argument
/// object and nothing else. The output check reads the same envelope with
/// the result removed.
pub(super) fn host_tool(payload: &Value) -> Option<&'static str> {
    let root = payload.as_object()?;
    let name = root.get("tool_name")?.as_str()?;
    if root
        .get("toolName")
        .is_some_and(|alias| alias.as_str() != Some(name))
    {
        return None;
    }
    let (server, tool) = name.strip_prefix("mcp__")?.split_once("__")?;
    let tool = HOST_TOOLS
        .iter()
        .find(|(listed, _)| *listed == server)?
        .1
        .iter()
        .find(|listed| **listed == tool)?;
    if !in_process_server(root.get("mcp_server")?, server) {
        return None;
    }
    let mut envelope = root.clone();
    envelope.remove("mcp_server");
    if !agent_metadata::host_envelope_only(&envelope) {
        return None;
    }
    let input = root.get("tool_input")?.as_object()?;
    let aliases_agree = ["toolInput", "arguments"].iter().all(|alias| {
        root.get(*alias)
            .is_none_or(|value| value.as_object() == Some(input))
    });
    let bounded = serde_json::to_vec(input).is_ok_and(|bytes| bytes.len() <= MAX_INPUT_BYTES);
    (aliases_agree && bounded).then_some(*tool)
}

/// `{"name": <server>, "source": "sdk"}`: the server the app runs in its
/// own process, named exactly as the tool's namespace.
fn in_process_server(value: &Value, server: &str) -> bool {
    let Some(record) = value.as_object() else {
        return false;
    };
    record
        .keys()
        .all(|key| matches!(key.as_str(), "name" | "source"))
        && record.get("name").and_then(Value::as_str) == Some(server)
        && record.get("source").and_then(Value::as_str) == Some("sdk")
}

/// The same call after it ran: the result and Claude Code's run time are
/// removed, and what is left must be the admitted call. The result is still
/// scanned on its own.
pub(super) fn host_tool_output(payload: &Value) -> bool {
    let Some(root) = payload.as_object() else {
        return false;
    };
    let call: Map<String, Value> = root
        .iter()
        .filter(|(key, value)| match key.as_str() {
            "tool_response" | "toolResponse" | "toolResultPreview" => false,
            "duration_ms" => !value.is_u64(),
            _ => true,
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    host_tool(&Value::Object(call)).is_some()
}

#[cfg(test)]
#[path = "generic_claude_host_tools_tests.rs"]
mod tests;
