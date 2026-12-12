//! Control routes whose work is one Guard library call that also shapes the
//! reply: policy lookups, bulk allow-once and the resume retry.
//!
//! The route, the caller check and the body read are the daemon's. The call
//! answers `{"status", "body", "no_store"}` and the daemon writes exactly
//! that; see `control_route_calls.py`.

use guard_contracts::{HookAdapterHostV1, GUARD_STORE_MAX_REQUEST_BYTES};
use serde_json::{json, Map, Value};

use crate::hook_adapter_op::codex_live_input::MAX_STORE_INPUT_BYTES;

use super::super::super::library::{self, CallError};
use super::super::records::now_isoformat;
use super::super::{NativeReads, ReadConfig};
use super::DROPPED;

const CODEX_LIVE_DECISION: &str = "hook.codex_live_decision";

/// The library call that answers `POST path`, with its path arguments.
pub(in crate::daemon_edge) fn route(path: &str) -> Option<(&'static str, Map<String, Value>)> {
    let name = match path {
        "/v1/policy/resolve" => "route.policy_resolve",
        "/v1/policy/claim" => "route.policy_claim",
        "/v1/requests/bulk-allow-once" => "route.bulk_allow_once",
        "/v1/insights/share" => "route.insights_share",
        "/v1/policy/cloud-exception-requests" => "route.cloud_exception_request_create",
        "/v1/operations/block" => "route.operation_block",
        "/v1/cloud-review" => "route.cloud_review_update",
        "/v1/command-queue/worker/refresh" => "route.command_queue_refresh",
        "/v1/cloud-actions/status" => "route.cloud_actions_check",
        "/v1/protection/repair/approval-gate/setup" => "route.approval_gate_setup",
        "/v1/update/channel" => "route.update_channel",
        _ if pulse_action(path).is_some() => {
            let mut args = Map::new();
            args.insert(
                "action".to_owned(),
                Value::String(pulse_action(path).unwrap_or_default().to_owned()),
            );
            return Some(("route.approval_gate_pulse", args));
        }
        "/v1/repair" | "/v1/protection/remove-hooks" => {
            let mut args = Map::new();
            args.insert("path".to_owned(), Value::String(path.to_owned()));
            return Some(("route.repair", args));
        }
        _ if runs_handler(path) => {
            let mut args = Map::new();
            args.insert("path".to_owned(), Value::String(path.to_owned()));
            return Some(("route.handler_post", args));
        }
        _ => return segment_route(path),
    };
    Some((name, Map::new()))
}

/// The resident library call that answers `POST path`, for services whose
/// state outlives one request: a custom-extension discovery job runs on in
/// the resident after the request that started it.
pub(in crate::daemon_edge) fn resident_route(
    path: &str,
    user_home: Option<&str>,
) -> Option<(&'static str, Map<String, Value>)> {
    if path == "/v1/policy/sync" {
        // An accepted bundle republishes the resident's extension controls.
        return Some(("route.policy_sync", Map::new()));
    }
    if let ["v1", "requests", request_id, "live-decision"] =
        crate::daemon_route_paths::segments(path).as_slice()
    {
        // The waiting Codex hook's decision is re-reviewed by the resident's
        // hook worker before the store records it.
        let mut args = Map::new();
        args.insert("request_id".to_owned(), Value::from(*request_id));
        args.insert("home_dir".to_owned(), user_home.into());
        return Some((CODEX_LIVE_DECISION, args));
    }
    if crate::daemon_route_paths::route_class(path) != "local_cli" {
        return None;
    }
    let mut args = Map::new();
    args.insert(
        "op".to_owned(),
        Value::String(local_cli_op(path).to_owned()),
    );
    Some(("route.local_cli_post", args))
}

/// The custom-extension service method that answers `POST
/// /v1/local-clis/<action>`; `apply` answers any other local-CLI path.
fn local_cli_op(path: &str) -> &'static str {
    match path.rsplit('/').next().unwrap_or_default() {
        "preview" => "preview",
        "recognize" => "recognize",
        "discover" => "discover_items",
        "forget" => "forget",
        "provider-actions" => "provider_actions",
        "provider-workflows" => "provider_workflows",
        "registry-search" => "registry_search",
        "registry-setup" => "registry_setup",
        "refresh-job" => "refresh_job",
        "mcp-skills" => "mcp_skills",
        "skills" => "skills",
        _ => "apply",
    }
}

/// Complete a waiting Codex hook's terminal block at the edge. An allow
/// needs the hook worker to review the original action before spending it.
fn codex_live_without_review(
    args: &Map<String, Value>,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value, bool)> {
    let Some((id, now)) = args
        .get("request_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .zip(now_isoformat())
    else {
        return Some((DROPPED, Value::Null, false));
    };
    let answer = reads.store_write(
        config,
        "complete_codex_live_decision",
        json!({
            "request_id": id,
            "now": now,
            "cwd": config.daemon_cwd.as_deref(),
            "fresh_allow_authorized": false,
        }),
    );
    match answer {
        Err(false) => None,
        Ok(body)
            if body["completed"] == false
                && body["error"] == "fresh_policy_revalidation_failed" =>
        {
            None
        }
        Ok(body) if body["completed"] == true && body["action"] == "block" => {
            Some((200, body, false))
        }
        Ok(body) if body["completed"] == false => Some((409, body, false)),
        // Completion may already have committed. Do not send a second write.
        _ => Some((DROPPED, Value::Null, false)),
    }
}

fn codex_live_input_context(
    args: &Map<String, Value>,
    payload: &Map<String, Value>,
    config: &ReadConfig,
) -> Option<Value> {
    let raw = payload.get("hook_input")?.as_str()?;
    if raw.len() > MAX_STORE_INPUT_BYTES {
        return None;
    }
    let environment = ["HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "PATH"]
        .into_iter()
        .filter_map(|key| std::env::var_os(key).map(|value| (key, value)))
        .map(|(key, value)| Some((key.to_owned(), value.into_string().ok()?)))
        .collect::<Option<_>>()?;
    let expanded = crate::hook_direct::saved_decision::review_request::expanded_home(&environment)?;
    let home = args
        .get("home_dir")
        .and_then(Value::as_str)
        .filter(|home| !home.is_empty())?;
    // The worker may start in the published daemon directory. Use the
    // observed cwd only when it also describes the worker.
    let cwd = std::env::current_dir()
        .ok()?
        .into_os_string()
        .into_string()
        .ok()?;
    if config
        .daemon_cwd
        .as_deref()
        .is_some_and(|configured| configured != cwd)
    {
        return None;
    }
    let tilde_home = (!expanded.starts_with('~')).then_some(expanded);
    let path = environment.get("PATH").filter(|value| !value.is_empty());
    let host = HookAdapterHostV1 {
        tilde_home: tilde_home.clone(),
        default_home: tilde_home,
        cwd: Some(cwd),
    };
    live_context_within_store_limit(raw, home, path.map(String::as_str), &host)
        .then(|| json!({"home_dir": home, "path_env": path, "host": host}))
}

fn live_context_within_store_limit(
    raw: &str,
    home: &str,
    path: Option<&str>,
    host: &HookAdapterHostV1,
) -> bool {
    // Bound the worker's ASCII JSON encoding, including the fixed object
    // syntax, and leave room for the rest of the store request.
    let escaped_bytes: usize = [
        Some(raw),
        Some(home),
        path,
        host.tilde_home.as_deref(),
        host.default_home.as_deref(),
        host.cwd.as_deref(),
    ]
    .into_iter()
    .flatten()
    .flat_map(str::chars)
    .map(|ch| match ch {
        '"' | '\\' => 2,
        ' '..='~' => 1,
        '\u{10000}'..=char::MAX => 12,
        _ => 6,
    })
    .sum();
    escaped_bytes < GUARD_STORE_MAX_REQUEST_BYTES - 64 * 1024 - 128
}

/// Answer a resident route, invoking its library worker for any remaining work.
pub(super) fn respond_resident(
    config: &ReadConfig,
    reads: &NativeReads,
    name: &str,
    mut args: Map<String, Value>,
    payload: &Map<String, Value>,
) -> Option<(u16, Value, bool)> {
    if name == CODEX_LIVE_DECISION {
        if let Some(answer) = codex_live_without_review(&args, config, reads) {
            return Some(answer);
        }
        if let Some(context) = codex_live_input_context(&args, payload, config) {
            args.insert("live_input_context".to_owned(), context);
        }
    }
    respond(args, payload, |args| {
        library::call_resident(config, name, args)
    })
}

/// `POST` paths the extension-control service answers in the resident
/// library process, where a preview's proof waits for its apply.
pub(in crate::daemon_edge) const EXTENSION_CONTROL_WRITES: [&str; 7] = [
    "/v1/extension-controls/preview",
    "/v1/extension-controls/test",
    "/v1/extension-controls/inspect",
    "/v1/extension-controls/apply",
    "/v1/extension-controls/refresh",
    "/v1/extension-controls/recover-authority",
    "/v1/extension-controls/acknowledge-degraded",
];

/// The resident call that answers an extension-control `method path`.
pub(in crate::daemon_edge) fn extension_control<'a>(
    config: &'a super::super::ReadConfig,
) -> impl FnOnce(Value) -> Result<Value, CallError> + 'a {
    move |args| library::call_resident(config, "route.extension_control", args)
}

/// The arguments naming `method path` for `route.extension_control`.
pub(in crate::daemon_edge) fn extension_control_args(
    method: &str,
    path: &str,
) -> Map<String, Value> {
    let mut args = Map::new();
    args.insert("method".to_owned(), Value::String(method.to_owned()));
    args.insert("path".to_owned(), Value::String(path.to_owned()));
    args
}

const HARNESS_VERSION_WRITES: [&str; 3] = [
    "/v1/harness-versions/refresh",
    "/v1/harness-versions/acknowledge",
    "/v1/harness-versions/clear-acknowledgement",
];
const WORKSPACE_ASSESSMENT_WRITES: [&str; 7] = [
    "/v1/supply-chain/workspace-assessments",
    "/v1/supply-chain/workspace-fix-proposals",
    "/v1/supply-chain/workspace-export-preview",
    "/v1/supply-chain/workspace-assessments/run",
    "/v1/supply-chain/workspace-assessments/cancel",
    "/v1/supply-chain/workspace-assessments/pause",
    "/v1/supply-chain/workspace-assessments/resume",
];
const FIX_PROPOSALS_PREFIX: &str = "/v1/supply-chain/workspace-fix-proposals/";
const SWARM_WRITES: [&str; 3] = ["/v1/swarm/launch", "/v1/swarm/action", "/v1/swarm/events"];

/// Whether `route.handler_post` runs the daemon's own handler for `path`
/// (`routes/calls.py`).
/// The Yanez Pulse setup action of `POST /v1/approval-gate/pulse/<action>`.
fn pulse_action(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/approval-gate/pulse/")
        .filter(|action| PULSE_ACTIONS.contains(action))
}

const PULSE_ACTIONS: [&str; 5] = ["enroll", "confirm", "poll", "disable", "recover"];

fn runs_handler(path: &str) -> bool {
    if SWARM_WRITES.contains(&path)
        || HARNESS_VERSION_WRITES.contains(&path)
        || WORKSPACE_ASSESSMENT_WRITES.contains(&path)
    {
        return true;
    }
    if crate::daemon_route_paths::route_class(path) != "none" {
        return false;
    }
    if path.starts_with(FIX_PROPOSALS_PREFIX) && path.ends_with("/apply") {
        return true;
    }
    matches!(
        crate::daemon_route_paths::segments(path).as_slice(),
        ["v1", "mcp-policy", "requests", _, "decision"]
    )
}

/// Routes with path arguments, split as the daemon splits its path.
fn segment_route(path: &str) -> Option<(&'static str, Map<String, Value>)> {
    // The daemon answers its extension-control and local-CLI paths first.
    if crate::daemon_route_paths::route_class(path) != "none" {
        return None;
    }
    let parts = crate::daemon_route_paths::segments(path);
    let (name, fields) = match parts.as_slice() {
        ["v1", "requests", request_id, "resume"] => (
            "route.request_resume_retry",
            vec![("request_id", *request_id)],
        ),
        ["v1", "harnesses", harness, action] => (
            "route.harness_action",
            vec![("harness", *harness), ("action", *action)],
        ),
        _ => return None,
    };
    let args = fields
        .into_iter()
        .map(|(key, value)| (key.to_owned(), Value::String(value.to_owned())))
        .collect();
    Some((name, args))
}

/// The reply: status, body and whether it must not be cached. `None` when
/// the library could not be reached, so the request is relayed untouched.
pub(in crate::daemon_edge) fn respond(
    mut args: Map<String, Value>,
    payload: &Map<String, Value>,
    call: impl FnOnce(Value) -> Result<Value, CallError>,
) -> Option<(u16, Value, bool)> {
    args.insert("payload".to_owned(), Value::Object(payload.clone()));
    match call(Value::Object(args)) {
        Ok(answer) => Some(reply(answer)),
        Err(CallError::Unavailable) => None,
        // The daemon's handler raised: the connection closes unanswered.
        Err(CallError::Raised(_) | CallError::NoAnswer) => Some((DROPPED, Value::Null, false)),
    }
}

fn reply(answer: Value) -> (u16, Value, bool) {
    let status = answer
        .get("status")
        .and_then(Value::as_u64)
        .and_then(|status| u16::try_from(status).ok())
        .filter(|status| (100..600).contains(status));
    let no_store = answer.get("no_store").and_then(Value::as_bool);
    match (status, answer.get("body"), no_store) {
        (Some(status), Some(body @ Value::Object(_)), Some(no_store)) => {
            (status, body.clone(), no_store)
        }
        _ => (DROPPED, Value::Null, false),
    }
}

/// Runs `name` through the Guard CLI.
pub(in crate::daemon_edge) fn call_library<'a>(
    config: &'a super::super::ReadConfig,
    name: &'a str,
) -> impl FnOnce(Value) -> Result<Value, CallError> + 'a {
    move |args| library::call(config, name, args)
}

#[cfg(all(test, unix))]
#[path = "daemon_edge_route_calls_tests.rs"]
mod tests;
