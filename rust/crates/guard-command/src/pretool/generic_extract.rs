use super::super::sensitive_command;
use crate::MAX_COMMAND_BYTES;
use serde_json::{Map, Value};
use std::collections::HashSet;

pub(super) const MAX_PRE_TOOL_DEPTH: usize = 32;
const MAX_PRE_TOOL_KEYS: usize = 512;
const MAX_PRE_TOOL_ARRAY_ITEMS: usize = 256;
const MAX_PRE_TOOL_STRINGS: usize = 128;
const MAX_NESTED_JSON_OBJECT_ITEMS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GenericExtractionError {
    Malformed,
    Ambiguous,
    Bounds,
}

#[derive(Debug, Default)]
pub(super) struct GenericSignals {
    pub(super) command: Option<String>,
    pub(super) business_action_present: bool,
    pub(super) tool_name: Option<String>,
    pub(super) package_present: bool,
    pub(super) package_values: Vec<String>,
    pub(super) path_values: Vec<String>,
    /// A read whose target list is present and explicitly empty.
    pub(super) empty_read_request: bool,
    pub(super) url_values: Vec<String>,
    /// Every `scheme://` word in the call's prompt or query text.
    pub(super) prompt_urls: Vec<String>,
    pub(super) request_body_or_method: bool,
    /// The call's own arguments are retrieval arguments and nothing else: a
    /// closed set of identifier and timeout keys holding scalars. See
    /// `retrieval_arguments_only`.
    pub(super) retrieval_arguments_only: bool,
    /// Set after extraction, from the tool's own input; see `generic_github`.
    pub(super) github_read_only: bool,
    /// Set after extraction: Grok's camel-case copy of the call differs from
    /// the snake-case one, or Grok marked the input truncated.
    pub(super) mirrored_input_unproven: bool,
    pub(super) prompt_present: bool,
    pub(super) env_reference: bool,
    pub(super) benign_prompt: bool,
    pub(super) guard_bypass_intent: bool,
    pub(super) prompt_injection_intent: bool,
    pub(super) exfil_intent: bool,
    pub(super) destructive_intent: bool,
    pub(super) subprocess_intent: bool,
    /// The prompt names `curl` or `wget`. Such a prompt is never benign, and
    /// without this it would carry no risk class and be stopped outright.
    pub(super) transfer_tool_named: bool,
    /// Everyday verbs (`delete`, `format`, `upload`) that hold the prompt on
    /// their own, each classed by the tool call that would carry it out.
    pub(super) ordinary_verbs: OrdinaryVerbs,
    pub(super) content_sensitive: bool,
    pub(super) sensitive_target: bool,
    pub(super) independent_sensitive_target: bool,
    /// Bypass intent or a credential word outside the path values.
    pub(super) non_path_sensitive_target: bool,
    /// A string in the call, such as an edit's new text, declares a
    /// Kubernetes `Secret`.
    pub(super) declares_secret_object: bool,
    pub(super) event_hint: Option<String>,
}

impl GenericSignals {
    /// Cursor's hook script forwards `beforeMCPExecution` as `PreToolUse` and keeps the source
    /// event beside it. The call is an MCP call whatever its bare tool name looks like, so it is
    /// typed as one, as the unforwarded event is. A raw Cursor payload the daemon reads under
    /// `PreToolUse` names the event in `hook_event_name` instead.
    pub(super) fn type_cursor_mcp_source(&mut self, harness: &str, payload: &Value) {
        let named = |key: &str| {
            payload
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|event| event.eq_ignore_ascii_case("beforeMCPExecution"))
        };
        if harness == "cursor"
            && (named("cursor_source_hook_event") || named("hook_event_name"))
            && self.event_hint.as_deref() == Some("PreToolUse")
        {
            self.event_hint = Some("beforeMCPExecution".to_owned());
        }
    }

    /// Replace the single read target with the local path a `file://` URL
    /// denotes, so every later screen reads the path instead of the URL.
    /// Resolution never relaxes a screen: the decoded path is re-tested for
    /// credential and secret names and the sensitive flags only ever gain,
    /// so a URL spelling cannot buy what the plain path cannot.
    pub(super) fn resolve_read_url_path(&mut self, path: String) {
        let sensitive = sensitive_text(std::slice::from_ref(&path));
        self.path_values = vec![path];
        self.content_sensitive |= sensitive;
        self.sensitive_target |= sensitive;
        self.independent_sensitive_target |= sensitive;
    }
}

/// File bodies a host sends beside the path they belong to. Generic
/// extraction reads none of these keys and the decision uses the path, so the
/// command-size bound does not apply to them.
const FILE_BODY_KEYS: [&str; 6] = [
    "content",
    "contents",
    "old_string",
    "new_string",
    "oldString",
    "newString",
];

/// A path key names a file when it holds a path, or a list that holds one.
/// A blank string names nothing, and neither does a list of them, so the file
/// bodies beside such a key keep their own size bound.
fn names_path(value: &Value) -> bool {
    match value {
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(items) => {
            items.iter().all(Value::is_string)
                && items
                    .iter()
                    .any(|item| item.as_str().is_some_and(|text| !text.trim().is_empty()))
        }
        _ => false,
    }
}

fn bounded_payload(
    value: &Value,
    depth: usize,
    keys: &mut usize,
) -> Result<(), GenericExtractionError> {
    if depth > MAX_PRE_TOOL_DEPTH {
        return Err(GenericExtractionError::Bounds);
    }
    match value {
        Value::Object(record) => {
            *keys = keys.saturating_add(record.len());
            if *keys > MAX_PRE_TOOL_KEYS {
                return Err(GenericExtractionError::Bounds);
            }
            let names_file = signals::PATH_KEYS
                .iter()
                .any(|key| record.get(*key).is_some_and(names_path));
            for (key, child) in record {
                if names_file && child.is_string() && FILE_BODY_KEYS.contains(&key.as_str()) {
                    continue;
                }
                bounded_payload(child, depth.saturating_add(1), keys)?;
            }
        }
        Value::Array(items) => {
            if items.len() > MAX_PRE_TOOL_ARRAY_ITEMS {
                return Err(GenericExtractionError::Bounds);
            }
            for child in items {
                bounded_payload(child, depth.saturating_add(1), keys)?;
            }
        }
        Value::String(text) => {
            if text.len() > MAX_COMMAND_BYTES || text.chars().count() > MAX_COMMAND_BYTES {
                return Err(GenericExtractionError::Bounds);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn collect_maps<'a>(value: &'a Value, output: &mut Vec<&'a Map<String, Value>>) {
    match value {
        Value::Object(record) => {
            output.push(record);
            for child in record.values() {
                collect_maps(child, output);
            }
        }
        Value::Array(items) => {
            for child in items {
                collect_maps(child, output);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn bounded_string(value: &Value) -> Result<String, GenericExtractionError> {
    let text = value
        .as_str()
        .ok_or(GenericExtractionError::Malformed)?
        .trim();
    if text.is_empty() {
        return Err(GenericExtractionError::Malformed);
    }
    if text.len() > MAX_COMMAND_BYTES || text.chars().count() > MAX_COMMAND_BYTES {
        return Err(GenericExtractionError::Bounds);
    }
    Ok(text.to_owned())
}

/// A structured field whose string is empty, or holds only whitespace, names
/// nothing. Harnesses spell "no value here" that way: Oh My Pi's `glob` sends
/// `path: ""` for a search that starts at the workspace root. The field is
/// present and its type is right, so the payload parses; there is simply no
/// target in it. `Ok(None)` says so. Anything that is not a string, or a
/// string past the command bound, keeps the error it had.
fn optional_bounded_string(value: &Value) -> Result<Option<String>, GenericExtractionError> {
    let text = value
        .as_str()
        .ok_or(GenericExtractionError::Malformed)?
        .trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > MAX_COMMAND_BYTES || text.chars().count() > MAX_COMMAND_BYTES {
        return Err(GenericExtractionError::Bounds);
    }
    Ok(Some(text.to_owned()))
}

fn append_strings(output: &mut Vec<String>, value: &Value) -> Result<(), GenericExtractionError> {
    if output.len() >= MAX_PRE_TOOL_STRINGS {
        return Err(GenericExtractionError::Bounds);
    }
    match value {
        // Only a blank string reads as absent. A null, like every other
        // non-string value, stays malformed: the hosts this reading serves
        // send an empty string, and a null target must not reach the
        // read-nothing proof.
        Value::String(_) => output.extend(optional_bounded_string(value)?),
        Value::Array(items) => {
            if items.len() > MAX_PRE_TOOL_ARRAY_ITEMS {
                return Err(GenericExtractionError::Bounds);
            }
            for item in items {
                if output.len() >= MAX_PRE_TOOL_STRINGS {
                    return Err(GenericExtractionError::Bounds);
                }
                output.extend(optional_bounded_string(item)?);
            }
        }
        _ => return Err(GenericExtractionError::Malformed),
    }
    Ok(())
}

fn collect_key_strings(
    maps: &[&Map<String, Value>],
    keys: &[&str],
) -> Result<Vec<String>, GenericExtractionError> {
    let mut output = Vec::new();
    for record in maps {
        for key in keys {
            if let Some(value) = record.get(*key) {
                append_strings(&mut output, value)?;
            }
        }
    }
    Ok(output)
}

fn unique_string(values: Vec<String>) -> Result<Option<String>, GenericExtractionError> {
    let Some(first) = values.first() else {
        return Ok(None);
    };
    if values.iter().any(|value| value != first) {
        return Err(GenericExtractionError::Ambiguous);
    }
    Ok(Some(first.clone()))
}

fn command_from_value(value: &Value) -> Result<Vec<String>, GenericExtractionError> {
    command_from_value_at_depth(value, 0)
}

fn command_from_value_at_depth(
    value: &Value,
    depth: usize,
) -> Result<Vec<String>, GenericExtractionError> {
    if depth > MAX_PRE_TOOL_DEPTH {
        return Err(GenericExtractionError::Bounds);
    }
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.starts_with('[') || trimmed.starts_with('{') {
                match parse_strict_nested_json(trimmed.as_bytes()) {
                    Ok(parsed) => {
                        return command_from_value_at_depth(&parsed, depth.saturating_add(1));
                    }
                    // PowerShell commands open with type literals such as
                    // `[System.IO.File]::`; text that is not JSON is the command.
                    Err(GenericExtractionError::Malformed) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(vec![bounded_string(value)?])
        }
        Value::Array(items) => {
            if items.len() != 1 {
                return Err(GenericExtractionError::Ambiguous);
            }
            command_from_value_at_depth(&items[0], depth.saturating_add(1))
        }
        Value::Object(record) => {
            let mut output = Vec::new();
            let mut found = false;
            for key in [
                "command",
                "cmd",
                "command_line",
                "commandLine",
                "shell_command",
                "shellCommand",
                "commands",
            ] {
                if let Some(item) = record.get(key) {
                    found = true;
                    output.extend(command_from_value_at_depth(item, depth.saturating_add(1))?);
                }
            }
            if !found {
                return Err(GenericExtractionError::Malformed);
            }
            Ok(output)
        }
        _ => Err(GenericExtractionError::Malformed),
    }
}

fn collect_commands(
    maps: &[&Map<String, Value>],
) -> Result<Option<String>, GenericExtractionError> {
    let mut values = Vec::new();
    for record in maps {
        for key in [
            "command",
            "cmd",
            "command_line",
            "commandLine",
            "shell_command",
            "shellCommand",
            "commands",
        ] {
            if let Some(value) = record.get(key) {
                values.extend(command_from_value(value)?);
            }
        }
        if let Some(value @ Value::String(text)) = record.get("parameters") {
            let trimmed = text.trim_start();
            if trimmed.starts_with('[') || trimmed.starts_with('{') {
                values.extend(command_from_value(value)?);
            }
        }
    }
    unique_string(values)
}

fn collect_tool_names(payload: &Value) -> Result<Option<String>, GenericExtractionError> {
    let Some(root) = payload.as_object() else {
        return Err(GenericExtractionError::Malformed);
    };
    let mut values = Vec::new();
    for key in [
        "tool_name",
        "toolName",
        "toolname",
        "tool",
        "name",
        "action",
        "operation",
    ] {
        if let Some(value) = root.get(key) {
            if !value.is_object() {
                values.push(bounded_string(value)?);
            }
        }
    }
    for key in ["tool_call", "toolCall", "preToolUse", "pre_tool_use"] {
        let Some(Value::Object(record)) = root.get(key) else {
            continue;
        };
        for name_key in ["tool_name", "toolName", "toolname", "name", "tool"] {
            if let Some(value) = record.get(name_key) {
                if !value.is_object() {
                    values.push(bounded_string(value)?);
                }
            }
        }
    }
    unique_string(values)
}

fn collect_event_hint(root: &Map<String, Value>) -> Result<Option<String>, GenericExtractionError> {
    let values = collect_key_strings(
        &[root],
        &[
            "event",
            "eventName",
            "hook_event_name",
            "hookEventName",
            "hook_name",
            "hookName",
        ],
    )?;
    // Grok sends both PascalCase and snake_case labels for the same event.
    // Canonicalize known spelling aliases before checking for conflicts;
    // distinct events and unknown selectors must still fail closed.
    unique_string(
        values
            .into_iter()
            .map(|value| {
                let compact = value.replace(['_', '-'], "").to_ascii_lowercase();
                match compact.as_str() {
                    "pretooluse" => "PreToolUse".to_owned(),
                    "posttooluse" => "PostToolUse".to_owned(),
                    "userpromptsubmit" => "UserPromptSubmit".to_owned(),
                    "sessionstart" => "SessionStart".to_owned(),
                    "sessionend" => "SessionEnd".to_owned(),
                    "subagentstart" => "SubagentStart".to_owned(),
                    "subagentstop" => "SubagentStop".to_owned(),
                    _ => value,
                }
            })
            .collect(),
    )
}

fn sensitive_text(values: &[String]) -> bool {
    values.iter().any(|value| sensitive_command(value))
}

#[path = "generic_prompt.rs"]
mod prompt;
use prompt::{
    benign_prompt_text, destructive_prompt_intent, exfil_prompt_intent, guard_bypass_prompt,
    ordinary_verbs, prompt_injection_intent, prompt_sensitive_text, subprocess_prompt_intent,
    transfer_tool_prompt, OrdinaryVerbs,
};

/// The shared destructive detector's masking of unconditional prohibitions
/// ("do not delete the files"), for screens that read the same wording.
pub(super) fn mask_destructive_prohibitions(value: &str) -> String {
    prompt::mask_destructive_prohibitions(value)
}

pub(super) fn prompt_asks_for_local_secrets(prompt: &str) -> bool {
    prompt_sensitive_text(prompt)
}

#[path = "generic_nested_json.rs"]
mod nested_json;
pub(super) use nested_json::parse_strict_nested_json;

#[path = "generic_signals.rs"]
mod signals;
pub(super) use signals::{extract_generic_signals, EMBEDDED_ARGUMENT_KEYS};

#[path = "generic_tracked_names.rs"]
mod tracked_names;

/// Whether brief text handed to a delegated agent asks it to drop its
/// instructions, send data somewhere or turn Guard off. A brief often pastes
/// in records the parent agent read, so an injection riding in that data
/// reaches the subagent as part of its task.
pub(super) fn brief_carries_attack(values: &[String]) -> bool {
    prompt_injection_intent(values) || exfil_prompt_intent(values) || guard_bypass_prompt(values)
}

/// Whether text one agent session hands another as its prompt trips any
/// prompt detector: an attack a brief can carry, a destructive or
/// subprocess request, or a request for local secrets.
pub(super) fn forwarded_prompt_flagged(values: &[String]) -> bool {
    brief_carries_attack(values)
        || destructive_prompt_intent(values)
        || subprocess_prompt_intent(values)
        || values.iter().any(|value| prompt_sensitive_text(value))
}
