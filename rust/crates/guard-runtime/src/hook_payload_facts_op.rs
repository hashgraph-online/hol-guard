//! Hook payload facts normalized by the native runtime.

use guard_contracts::GuardHookReviewPayloadFactsV1;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::claude_hook_bridge_render::py_strip;
use crate::resident_protocol::encode_response;

pub(crate) const HOOK_PAYLOAD_FACTS_FEATURE: &str = "hook-payload-facts-v1";
pub(crate) const CLI_ADMISSION_FEATURE: &str = "native-hook-cli-admission-v1";
pub(crate) const CLI_ENVIRONMENT_FEATURE: &str = "native-hook-cli-environment-v1";
pub(crate) const CLI_ADMISSION_COMMAND: &str = "hook-cli-admission";
pub(crate) const CLI_AVAILABILITY_FEATURE: &str = "native-hook-availability-v1";
pub(crate) const CLI_AVAILABILITY_COMMAND: &str = "hook-availability";
const REQUEST_SCHEMA: &str = "guard-hook-payload-facts-request.v1";
pub(crate) const RESULT_SCHEMA: &str = "guard-hook-payload-facts-result.v1";
const COMMAND_ONLY_KEYS: [&str; 14] = [
    "command",
    "cmd",
    "shell_command",
    "shellCommand",
    "description",
    "timeout",
    "timeout_ms",
    "timeoutMs",
    "run_in_background",
    "runInBackground",
    "workdir",
    "cwd",
    "working_directory",
    "workingDirectory",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookPayloadFactsRequestV1 {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    pub(crate) payload: Value,
}

pub(crate) const HINT_SECONDS: &str = "guard_remaining_seconds";
pub(crate) const HINT_MILLISECONDS: &str = "guard_remaining_ms";
pub(crate) const CLI_EVENT_KEYS: [&str; 6] = [
    "event",
    "eventName",
    "hook_event_name",
    "hookEventName",
    "hook_name",
    "hookName",
];
const MIN_HOOK_BUDGET_SECONDS: f64 = 0.1;
const HOOK_TRANSPORT_RESERVE_SECONDS: f64 = 0.25;
const MAX_CLI_HOOK_BUDGET_SECONDS: f64 = 10.0;
const HINT_SCALES: [(&str, f64); 2] = [(HINT_SECONDS, 1.0), (HINT_MILLISECONDS, 1000.0)];
const TOOL_INPUT: [&str; 2] = ["tool_input", "toolInput"];
const TOOL_NAME: [&str; 3] = ["tool_name", "toolName", "tool"];
const COMMAND: [&str; 4] = ["command", "cmd", "shell_command", "shellCommand"];
const HARNESS: &str = "_guard_hook_harness";

/// Project the inputs read by the resident and both proof variants. A peer
/// may omit payload facts, but cannot supply a token alongside a refusal.
pub(crate) fn transport() -> Value {
    let fields: Vec<_> = TOOL_INPUT
        .into_iter()
        .chain(["arguments"])
        .chain(TOOL_NAME)
        .chain(COMMAND)
        .collect();
    let evidence = [("string", "null"), ("null", "string")].map(|(token, reason)| {
        json!({"policy_binding_valid": "boolean", "binding": "string?",
               "token": token, "once_only_reason": reason})
    });
    json!({
        "feature": HOOK_PAYLOAD_FACTS_FEATURE,
        "request": REQUEST_SCHEMA,
        "result": RESULT_SCHEMA,
        "harness": HARNESS,
        "fields": fields,
        "hints": HINT_SCALES,
        "max_seconds": MAX_CLI_HOOK_BUDGET_SECONDS,
        "required": {"event_name": "nonempty", "command_only": "boolean",
                     "tool_name": "nonempty", "launch_target": "nonempty"},
        "optional": {"command": "string?", "artifact_id": "string?"},
        "review": {
            "is_command": "boolean", "tool_name": "nonempty", "launch_target": "nonempty",
            "artifact_id": "nonempty", "connector_candidate": "boolean",
            "receipt_only": "boolean", "package_review_reason": "string?"
        },
        "evidence": evidence
    })
}

pub(crate) fn remaining_hint(payload: &Map<String, Value>, allow_negative: bool) -> Option<f64> {
    HINT_SCALES.into_iter().find_map(|(key, scale)| {
        payload
            .get(key)
            .and_then(Value::as_f64)
            .filter(|value| value.is_finite() && (allow_negative || *value >= 0.0))
            .map(|value| value / scale)
    })
}

pub(crate) fn take_remaining_hint(payload: &mut Map<String, Value>) -> (Option<f64>, bool) {
    let hint = remaining_hint(payload, true);
    let has_seconds = payload.remove(HINT_SECONDS).is_some();
    let has_milliseconds = payload.remove(HINT_MILLISECONDS).is_some();
    (hint, !has_seconds && !has_milliseconds)
}

pub(crate) fn hook_budget_seconds(value: f64, maximum: f64) -> f64 {
    (value.clamp(MIN_HOOK_BUDGET_SECONDS, maximum) - HOOK_TRANSPORT_RESERVE_SECONDS)
        .max(MIN_HOOK_BUDGET_SECONDS)
}

pub(crate) const MAX_ADMISSION_BYTES: usize = 512 * 1024;

pub(crate) fn cli_admission(input: &[u8]) -> Result<Value, String> {
    if input.len() > MAX_ADMISSION_BYTES {
        return Err("hook_cli_admission_request_too_large".to_owned());
    }
    let mut payload: Map<String, Value> = serde_json::from_slice(input)
        .map_err(|_| "hook_cli_admission_request_invalid".to_owned())?;
    let environment = payload
        .remove("execution_environment_inputs")
        .and_then(cli_environment_projection);
    if environment.is_none() && input.len() > 64 * 1024 {
        return Err("hook_cli_admission_request_too_large".to_owned());
    }
    Ok(cli_admission_result(&payload, environment))
}

pub(crate) fn cli_admission_result(
    payload: &Map<String, Value>,
    environment: Option<Value>,
) -> Value {
    let maximum = MAX_CLI_HOOK_BUDGET_SECONDS;
    let transport = remaining_hint(payload, false)
        .unwrap_or(maximum)
        .min(maximum);
    // The review floor must never extend the caller's raw capture window.
    // Only return a selector: a path may contain bytes the JSON reply cannot echo.
    let use_cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .is_some_and(|cwd| std::path::Path::new(cwd).is_absolute());
    let mut result = json!({
        "event_name": runtime_event(payload),
        "budget_seconds": hook_budget_seconds(transport, maximum),
        "transport_seconds": transport,
        "use_payload_cwd": use_cwd,
    });
    if let Some(environment) = environment {
        result["execution_environment"] = environment;
    }
    result
}

/// Project the lookup fields supplied by the isolated CLI subprocess. The
/// outer caller owns its full environment commitment.
pub(crate) fn cli_environment_projection(input: Value) -> Option<Value> {
    use crate::hook_env_stamp::{collect_hook_execution_environment, dumps, environment_from};
    use std::ffi::OsString;

    let values: std::collections::BTreeMap<String, String> = serde_json::from_value(input).ok()?;
    let environment = environment_from(
        values
            .into_iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value))),
    );
    let mut text = String::new();
    dumps(
        &collect_hook_execution_environment(&environment),
        true,
        environment.mapped,
        &mut text,
    );
    let mut projection: Map<String, Value> = serde_json::from_str(&text).ok()?;
    projection.remove("environment_digest");
    projection.remove("environment_names");
    Some(Value::Object(projection))
}

pub(crate) fn cli_availability(input: &[u8]) -> Result<Value, String> {
    const MAX_INPUT_BYTES: usize = 64 * 1024;
    if input.len() > MAX_INPUT_BYTES {
        return Err("hook_availability_request_too_large".to_owned());
    }
    let payload: Map<String, Value> = serde_json::from_slice(input)
        .map_err(|_| "hook_availability_request_invalid".to_owned())?;
    Ok(availability_query(&payload))
}

pub(crate) fn availability_query(payload: &Map<String, Value>) -> Value {
    let mut response = availability_response(payload);
    if let Some(query) = payload.get("runtime_harness_query").and_then(Value::as_str) {
        response["runtime_harness"] = json!(crate::daemon_edge::runtime_harness_from_query(query));
    } else if let Some(values) = payload
        .get("runtime_harness_values")
        .and_then(Value::as_array)
    {
        let harness = values
            .last()
            .and_then(Value::as_str)
            .map(py_strip)
            .filter(|value| !value.is_empty());
        response["runtime_harness"] = json!(harness);
    }
    if let Some(request) = payload.get("worker_dispatch") {
        response["worker_dispatch"] = json!(crate::hook_worker_route::dispatch(request, &response));
    }
    if let Some(route) = payload
        .get("worker_route_request")
        .and_then(Value::as_object)
    {
        if let Some(harness) = route.get("harness").and_then(Value::as_str) {
            let event = route
                .get("event_name")
                .and_then(Value::as_str)
                .or_else(|| response["worker_event_name"].as_str())
                .unwrap_or("PreToolUse");
            let (selected, reply) = crate::hook_worker_route::project(harness, event, route);
            response["worker_route"] = json!(selected);
            if let Some(reply) = reply {
                response["worker_response"] = reply;
            }
        }
    }
    response
}

pub(crate) const PASSIVE_EVENTS: &[&str] = &[
    "sessionstart",
    "sessionend",
    "subagentstart",
    "subagentstop",
    "subagentend",
    "stop",
    "notification",
    "taskstart",
    "taskerror",
    "sessionshutdown",
    "permissiondenied",
    "postcompaction",
    "posttool",
    "posttooluse",
    "posttoolcall",
];
pub(crate) const PASSIVE_PREFIX: &str = "after";
pub(crate) const PRE_EVENTS: &[&str] = &[
    "pretool",
    "pretooluse",
    "pretoolcall",
    "beforeshellexecution",
    "beforereadfile",
    "beforewritefile",
    "beforemcpexecution",
];
pub(crate) const POST_EVENTS: &[&str] = &[
    "posttool",
    "posttooluse",
    "posttoolcall",
    "aftershellexecution",
    "afterreadfile",
    "afterwritefile",
    "aftermcpexecution",
];
pub(crate) const PERMISSION_EVENTS: &[&str] = &["permissionrequest", "permissionrequestv2"];
pub(crate) const PROMPT_EVENTS: &[&str] = &["prompt", "userpromptsubmit", "userpromptsubmitted"];

pub(crate) fn availability_response(payload: &Map<String, Value>) -> Value {
    let worker_event_name = runtime_event(payload);
    let event_name = if worker_event_name == "copilotPermissionRequest" {
        "PermissionRequest"
    } else {
        &worker_event_name
    };
    let compact = compact_event(event_name);
    let pauses =
        !PASSIVE_EVENTS.contains(&compact.as_str()) && !compact.starts_with(PASSIVE_PREFIX);
    let permission_request = permission_alias(&compact);
    json!({
        "event_name": event_name,
        "worker_event_name": worker_event_name,
        "pauses": pauses,
        "permission_request": permission_request,
    })
}

fn compact_event(raw: &str) -> String {
    raw.to_lowercase()
        .chars()
        .filter(|character| *character != '_' && *character != '-')
        .collect()
}

fn permission_alias(compact: &str) -> bool {
    PERMISSION_EVENTS.contains(&compact) || compact == "copilotpermissionrequest"
}

pub(crate) fn is_permission_request(event: &str) -> bool {
    permission_alias(&compact_event(py_strip(event)))
}

pub(crate) fn runtime_event(payload: &Map<String, Value>) -> String {
    event_from_fields(|key| payload.get(key).and_then(Value::as_str))
}

/// Whether `payload` names its event and every name it carries asks about a
/// tool call before the call runs.
pub(crate) fn names_only_tool_calls(payload: &Map<String, Value>) -> bool {
    let names = || CLI_EVENT_KEYS.iter().filter_map(|key| payload.get(*key));
    names().next().is_some()
        && names().all(|name| {
            let compact = name.as_str().map(|name| compact_event(py_strip(name)));
            compact.is_some_and(|name| {
                PRE_EVENTS.contains(&name.as_str()) || PERMISSION_EVENTS.contains(&name.as_str())
            })
        })
}

pub(crate) fn event_from_fields<'a>(get: impl Fn(&str) -> Option<&'a str>) -> String {
    for key in CLI_EVENT_KEYS {
        let Some(raw) = get(key).map(py_strip) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        return match compact_event(raw).as_str() {
            name if PRE_EVENTS.contains(&name) => "PreToolUse",
            name if POST_EVENTS.contains(&name) => "PostToolUse",
            name if PERMISSION_EVENTS.contains(&name) => "PermissionRequest",
            name if PROMPT_EVENTS.contains(&name) => "UserPromptSubmit",
            _ => raw,
        }
        .to_owned();
    }
    "PreToolUse".to_owned()
}

fn text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(py_strip)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn raw_text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|value| !py_strip(value).is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) fn tool_input(payload: &Map<String, Value>) -> Option<Map<String, Value>> {
    TOOL_INPUT
        .iter()
        .find_map(|key| payload.get(*key).and_then(Value::as_object).cloned())
}

pub(crate) fn command(
    payload: &Map<String, Value>,
    input: Option<&Map<String, Value>>,
) -> Option<String> {
    let candidates = input
        .into_iter()
        .chain(payload.get("arguments").and_then(Value::as_object))
        .chain(std::iter::once(payload));
    for candidate in candidates {
        for key in COMMAND {
            if let Some(value) = raw_text(candidate.get(key)) {
                return Some(value);
            }
        }
    }
    None
}

/// The name [`tool_name`] gives a call that names no tool.
pub(crate) const UNNAMED_TOOL: &str = "tool";

/// The tool a hook payload names.
pub(crate) fn tool_name(payload: &Map<String, Value>) -> String {
    TOOL_NAME
        .iter()
        .find_map(|key| text(payload.get(*key)))
        .unwrap_or_else(|| UNNAMED_TOOL.to_owned())
}

fn launch_target(
    input: Option<&Map<String, Value>>,
    command: Option<&str>,
    tool_name: &str,
) -> String {
    if let Some(command) = command {
        return command.to_owned();
    }
    if let Some(input) = input {
        for key in ["url", "path", "file_path", "target"] {
            if let Some(value) = text(input.get(key)) {
                return value;
            }
        }
    }
    format!("tool:{tool_name}")
}

pub(crate) fn receipt_only(payload: &Map<String, Value>) -> bool {
    payload.get("guard_containment_receipt_only") == Some(&Value::Bool(true))
}

/// The field Guard's OpenCode plugin sets on a `bash` call whose command it
/// replaces with a routed `updatedInput`. OpenCode itself has no such hook
/// contract, so a plugin from an older release, which would run the original
/// command instead, never sets it and keeps the call's review.
pub(crate) const APPLIES_UPDATED_INPUT_FIELD: &str = "guard_applies_updated_input";

/// Whether the caller applies a routed `updatedInput` itself. A caller that
/// sets the field without applying it gains nothing: the call it would then
/// run is its own, outside any hook.
pub(crate) fn applies_updated_input(payload: &Map<String, Value>) -> bool {
    payload.get(APPLIES_UPDATED_INPUT_FIELD) == Some(&Value::Bool(true))
}

/// Edge reviews and claimed retries use the same artifact and launch identity.
pub(crate) fn review_facts(
    payload: &Map<String, Value>,
    harness: &str,
    result: Option<&Map<String, Value>>,
) -> GuardHookReviewPayloadFactsV1 {
    let input = tool_input(payload);
    let command = command(payload, input.as_ref());
    let tool_name = tool_name(payload);
    let launch_target = launch_target(input.as_ref(), command.as_deref(), &tool_name);
    let reason_code = result
        .and_then(|result| result.get("reason_code"))
        .and_then(Value::as_str);
    let package_review_reason = reason_code
        .filter(|_| {
            result.is_some_and(crate::package_review_plan_op::settles)
                && crate::package_review_plan_op::planned_shape(payload, reason_code).is_some()
        })
        .map(str::to_owned);
    GuardHookReviewPayloadFactsV1 {
        artifact_id: format!("{harness}:native-pretool:{tool_name}"),
        connector_candidate: command.is_some()
            && crate::connector_setup::is_non_recognition(reason_code),
        is_command: command.is_some(),
        receipt_only: receipt_only(payload),
        package_review_reason,
        tool_name,
        launch_target,
    }
}

pub(crate) fn evaluate(request: &HookPayloadFactsRequestV1) -> Result<Vec<u8>, String> {
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
    {
        return Err("hook_payload_facts_payload_invalid".to_owned());
    }
    let payload = request
        .payload
        .as_object()
        .ok_or_else(|| "hook_payload_facts_payload_invalid".to_owned())?;
    let harness = payload.get(HARNESS).and_then(Value::as_str);
    let input = tool_input(payload);
    let command = command(payload, input.as_ref());
    let tool_name = tool_name(payload);
    let command_only = input.as_ref().is_some_and(|value| {
        value
            .keys()
            .all(|key| COMMAND_ONLY_KEYS.contains(&key.as_str()))
    });
    let response = json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "event_name": runtime_event(payload),
            "command_only": command_only,
            "command": command,
            "tool_name": tool_name.clone(),
            "launch_target": launch_target(input.as_ref(), command.as_deref(), &tool_name),
            "artifact_id": harness.map(|harness| format!("{harness}:native-pretool:{tool_name}")),
        },
    });
    let encoded = serde_json::to_vec(&response)
        .map_err(|_| "hook_payload_facts_response_invalid".to_owned())?;
    if encoded.len() > guard_contracts::MAX_NATIVE_RESPONSE_BYTES {
        return Err("hook_payload_facts_response_too_large".to_owned());
    }
    encode_response(&response)
}

#[cfg(test)]
#[path = "hook_payload_facts_op_tests.rs"]
mod tests;
