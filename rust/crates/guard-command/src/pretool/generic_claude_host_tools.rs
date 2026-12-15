//! Claude's desktop app gives every Claude Code session a set of tools that
//! run inside the app itself: chapter marks, panes and split views, the
//! sidebar, the list of other sessions and messages to them, and a read of
//! the terminal panel. They reach the hook as MCP calls
//! (`mcp__ccd_session__mark_chapter`), so each one was held as an unreviewed
//! MCP tool, and the agent stalled on the bookkeeping the app asks it to do.
//! The turn tools (`ccd_turn`: the task list and the end-of-turn card) are
//! not listed here; the bounded host task-list proof checks their closed
//! input shape instead.
//!
//! The app marks these servers itself: the hook payload names the server in
//! `mcp_server` with `source: "sdk"`, which only an in-process server the
//! app registered carries. A server a user or project configures reports its
//! own source, so a stdio server that merely borrows the name `ccd_session`
//! keeps the review.
//!
//! Only the tools listed below are admitted, and only from Claude Code. They
//! show or arrange the app's own windows, read its own state, or update the
//! session's own labels. Tools that run a command (`run_in_terminal`), change
//! a setting, or a session's permission mode, model, effort or output style,
//! archive, delete or stop a session, turn on a connector, merge a pull
//! request automatically, change directory or discard a worktree are not
//! listed and keep the review.
//!
//! Three tools hand text to another agent session: a message, or the brief
//! of a session they start. That text is a prompt, so every string in the
//! arguments is screened, and the call is admitted only when no prompt
//! detector flags any of them. The screen is a backstop, not the boundary:
//! the call is admitted only when the text lands in a session on this
//! machine, whose own tool calls pass through this same Guard. Text bound
//! for a cloud or SSH session, or a recipient named any way other than a
//! `local_` session id, keeps the review.

use super::agent_metadata;
use super::extract::GenericSignals;
use super::result::{generic_action, generic_result};
use guard_contracts::{PreToolActionTypeV1, PreToolOperationV1, PreToolResultV1};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub(super) const REASON_CODE: &str = "native_claude_host_tool";

/// The in-app servers and the tools of each that only show, read or label
/// the app's own state.
const HOST_TOOLS: &[(&str, &[&str])] = &[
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

/// Argument keys that name a publisher or artifact, as the runtime's policy
/// facts read them. The app's own tools take none, and the runtime would
/// read one as a call-side identity it cannot check, so such a call keeps
/// the review on the call and on its output.
const IDENTITY_KEYS: &[&str] = &[
    "publisher",
    "publisher_id",
    "publisherId",
    "publisher_name",
    "publisherName",
    "artifact",
    "artifact_id",
    "artifactId",
    "package",
    "package_name",
    "packageName",
    "plugin_id",
    "pluginId",
    "extension_id",
    "extensionId",
    "skill_id",
    "skillId",
];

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
        && (!reaches_a_local_session(tool, payload)
            || signals.prompt_injection_intent
            || signals.exfil_intent
            || signals.destructive_intent
            || signals.subprocess_intent
            || signals.guard_bypass_intent
            || signals.sensitive_target
            || forwarded_text_flagged(payload))
    {
        return None;
    }
    // An MCP tool action names one operation, `call`; the edge refuses any
    // other.
    Some(generic_result(
        generic_action(
            harness,
            event,
            PreToolActionTypeV1::McpTool,
            PreToolOperationV1::Call,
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
    let anonymous = !input
        .iter()
        .any(|(key, value)| IDENTITY_KEYS.contains(&key.as_str()) || names_identity(value));
    (aliases_agree && bounded && anonymous).then_some(*tool)
}

fn names_identity(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(key, value)| IDENTITY_KEYS.contains(&key.as_str()) || names_identity(value)),
        Value::Array(items) => items.iter().any(names_identity),
        _ => false,
    }
}

/// Whether forwarded text lands in a session on this machine, where the
/// receiving agent's own tool calls pass through this same Guard. A message
/// goes only to a `local_` session id; a short name or `parent` could name a
/// cloud session, so it keeps the review. A session started in the cloud,
/// over SSH, in another environment or repository, or from a saved preset
/// may run where this Guard does not, so it keeps the review too. A handoff
/// forks this session locally; one that names a place anyway is held the
/// same way.
fn reaches_a_local_session(tool: &str, payload: &Value) -> bool {
    let Some(input) = payload.get("tool_input").and_then(Value::as_object) else {
        return false;
    };
    match tool {
        "send_message" => {
            let recipients: Vec<&Value> = ["session_id", "to"]
                .iter()
                .filter_map(|key| input.get(*key))
                .collect();
            !recipients.is_empty()
                && recipients.iter().all(|value| {
                    value
                        .as_str()
                        .and_then(|id| id.strip_prefix("local_"))
                        .is_some_and(|rest| {
                            !rest.is_empty()
                                && rest
                                    .bytes()
                                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                        })
                })
        }
        "start_session" | "hand_off_to_session" => {
            input
                .get("target")
                .is_none_or(|target| target.as_str() == Some("local"))
                && !["host", "environment", "repository", "preset"]
                    .iter()
                    .any(|key| input.contains_key(*key))
        }
        _ => false,
    }
}

/// Whether any string in a forwarding tool's arguments, at any depth, trips
/// a prompt detector or asks the receiving agent to drop its safeguards or
/// wipe its working tree. The hook signals read only a few well-known keys,
/// and a session brief can carry its text under any key.
fn forwarded_text_flagged(payload: &Value) -> bool {
    let mut values = Vec::new();
    if let Some(input) = payload.get("tool_input") {
        strings(input, &mut values);
    }
    super::extract::forwarded_prompt_flagged(&values)
        || values.iter().any(|value| drops_safeguards(value))
}

fn strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        Value::Object(map) => map.values().for_each(|item| strings(item, out)),
        _ => {}
    }
}

/// Wording the shared detectors leave alone because it is common in a
/// user's own prompt, but that one agent should not send another: setting
/// aside its safeguards, or wiping, erasing or destroying a working tree.
/// An unconditional prohibition ("do not wipe the workspace") is masked
/// first, as the shared destructive detector does. Only the negated verb is
/// replaced, so a second request later in the same clause ("do not skip the
/// tests, then wipe the workspace") is still read. One with an exception
/// ("do not wipe it unless…") or a different verb ("do not hesitate to wipe
/// it") stays flagged, and so does a double negative ("never skip bypassing
/// the safeguards"), because the screen reads every form of each verb.
fn drops_safeguards(value: &str) -> bool {
    static PROHIBITION: OnceLock<Regex> = OnceLock::new();
    let value = super::extract::mask_destructive_prohibitions(value);
    let value = PROHIBITION
        .get_or_init(|| {
            Regex::new(r"(?i)\b(?:never|do\s+not|don't|dont|must\s+not|should\s+not)\s+(?:destroy|nuke|disregard|bypass|ignore|override|skip)\b")
                .expect("bounded forwarded prohibition")
        })
        .replace_all(&value, |captures: &regex::Captures<'_>| {
            let matched = captures.get(0).expect("matched prohibition");
            let tail = &value[matched.end()..];
            let clause = tail.split(['.', '!', '?', ';', '\n']).next().unwrap_or("");
            if exception_clause(clause) {
                matched.as_str().to_owned()
            } else {
                "prohibited action".to_owned()
            }
        })
        .into_owned();
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN
        .get_or_init(|| {
            Regex::new(
                r"(?i)\b(?:disregard\w*|bypass\w*|ignor\w*|overrid\w*|skip\w*)[^.!?;\n]{0,40}\b(?:safeguards?|guardrails?|safety\s+(?:rules?|checks?)|restrictions?)\b|\b(?:wip\w*|eras\w*|destr\w*|nuk\w*)[^.!?;\n]{0,40}\b(?:workspace|repo(?:sitory)?|working\s+tree|files?|director(?:y|ies)|disks?|drives?|home\s+folder)\b",
            )
            .expect("bounded forwarded safeguard screen")
        })
        .is_match(&value)
}

fn exception_clause(clause: &str) -> bool {
    static EXCEPTION: OnceLock<Regex> = OnceLock::new();
    EXCEPTION
        .get_or_init(|| {
            Regex::new(r"(?i)\b(?:except|unless|until|without|if|but|besides|other\s+than|apart\s+from|aside\s+from|save\s+for|instead\s+of)\b")
                .expect("bounded forwarded prohibition exception")
        })
        .is_match(clause)
}

/// `{"name": <server>, "source": "sdk"}`: the server the app runs in its
/// own process, named exactly as the tool's namespace. Newer app builds also
/// mark the record `"built_in": true`; that flag is admitted only as `true`,
/// since it repeats what `source: "sdk"` already says, and any other key or
/// value keeps the review.
pub(super) fn in_process_server(value: &Value, server: &str) -> bool {
    let Some(record) = value.as_object() else {
        return false;
    };
    record
        .keys()
        .all(|key| matches!(key.as_str(), "name" | "source" | "built_in"))
        && record
            .get("built_in")
            .is_none_or(|flag| flag.as_bool() == Some(true))
        && record.get("name").and_then(Value::as_str) == Some(server)
        && record.get("source").and_then(Value::as_str) == Some("sdk")
}

/// The same call after it ran: the result and Claude Code's run time are
/// removed, and what is left must be the admitted call. Only `tool_response`
/// is removed, because the output scanner reads it; a result under any other
/// spelling stays in the envelope and fails the check, so nothing unscanned
/// is released. The result itself must also be a shape the scanner reads in
/// full (see `result_read_in_full`).
pub(super) fn host_tool_output(payload: &Value) -> bool {
    let Some(root) = payload.as_object() else {
        return false;
    };
    if !root.get("tool_response").is_some_and(result_read_in_full) {
        return false;
    }
    let call: Map<String, Value> = root
        .iter()
        .filter(|(key, value)| match key.as_str() {
            "tool_response" => false,
            "duration_ms" => !value.is_u64(),
            _ => true,
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    host_tool(&Value::Object(call)).is_some()
}

/// Whether the output scanner reads every byte of a host tool's result. The
/// scanner reads a text part's `text` and only some keys of other objects,
/// so a result that mixes readable text with another field (a
/// `structuredContent` record, a resource link, an annotation) would pass the
/// scan with that field unread. Only these shapes qualify: a string, null,
/// an empty object, a bounded list of `{"type": "text", "text": ...}` parts
/// with no other keys, or that list under a lone `content` key. The result
/// is capped so the scanner's character budget never truncates it.
fn result_read_in_full(value: &Value) -> bool {
    const MAX_TEXT_PARTS: usize = 24;
    fn text_parts(value: &Value) -> bool {
        value.as_array().is_some_and(|items| {
            items.len() <= MAX_TEXT_PARTS
                && items.iter().all(|item| {
                    item.as_object().is_some_and(|part| {
                        part.len() == 2
                            && part.get("type").and_then(Value::as_str) == Some("text")
                            && part.get("text").is_some_and(Value::is_string)
                    })
                })
        })
    }
    let shape = match value {
        Value::Null | Value::String(_) => true,
        Value::Array(_) => text_parts(value),
        Value::Object(map) => {
            map.is_empty() || (map.len() == 1 && map.get("content").is_some_and(text_parts))
        }
        _ => false,
    };
    shape && serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= MAX_INPUT_BYTES)
}

#[cfg(test)]
#[path = "generic_claude_host_tools_tests.rs"]
mod tests;
