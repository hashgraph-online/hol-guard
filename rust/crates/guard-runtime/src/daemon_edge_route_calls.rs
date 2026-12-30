//! Control routes whose work is one Guard library call that also shapes the
//! reply: policy lookups, bulk allow-once and the resume retry.
//!
//! The route, the caller check and the body read are the daemon's. The call
//! answers `{"status", "body", "no_store"}` and the daemon writes exactly
//! that; see `control_route_calls.py`.

use serde_json::{Map, Value};

use super::super::super::library::{self, CallError};
use super::super::{NativeReads, ReadConfig};
use super::DROPPED;

#[path = "daemon_edge_codex_live.rs"]
mod codex_live;
use codex_live::CODEX_LIVE_DECISION;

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
/// Answer a resident route, invoking its library worker for any remaining work.
pub(super) fn respond_resident(
    config: &ReadConfig,
    reads: &NativeReads,
    name: &str,
    args: Map<String, Value>,
    payload: &Map<String, Value>,
) -> Option<(u16, Value, bool)> {
    if name == CODEX_LIVE_DECISION {
        return codex_live::respond(config, reads, args, payload);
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

/// Add an optional private display plan to the already completed inspection.
/// The original library request and all non-opted-in replies stay identical.
pub(in crate::daemon_edge) fn respond_extension_control(
    config: &ReadConfig,
    path: &str,
    payload: Map<String, Value>,
) -> Option<(u16, Value, bool)> {
    respond_terminal_with(path, payload, true, extension_control(config))
}

fn respond_extension_control_with(
    path: &str,
    mut payload: Map<String, Value>,
    call: impl FnOnce(Value) -> Result<Value, CallError>,
) -> Option<(u16, Value, bool)> {
    use guard_command::command_inspection_presentation as display;
    let offer = if path == "/v1/extension-controls/inspect" {
        payload.remove(display::DISPLAY_OFFER_FIELD)
    } else {
        None
    };
    let (status, mut body, no_store) =
        respond(extension_control_args("POST", path), &payload, call)?;
    if status == 200 {
        if let (Some(Value::String(offer)), Some(body)) = (offer, body.as_object_mut()) {
            if let Some(plan) = display::inspection_body_plan(&offer, body) {
                body.insert(display::DISPLAY_PLAN_FIELD.to_owned(), Value::String(plan));
            }
        }
    }
    Some((status, body, no_store))
}

/// Project the private terminal reply using the same accepted resident request.
/// An older worker may still return the ordinary body; a delivered malformed
/// marked reply is rejected explicitly, never relayed to a second evaluator.
fn respond_terminal_with(
    path: &str,
    mut payload: Map<String, Value>,
    enabled: bool,
    call: impl FnOnce(Value) -> Result<Value, CallError>,
) -> Option<(u16, Value, bool)> {
    use crate::command_inspection_projection_candidate::terminal_abi as terminal;
    use guard_command::command_inspection_presentation as display;

    const INSPECT: &str = "/v1/extension-controls/inspect";
    const REQUEST_FIELD: &str = "_inspection_terminal_offer";
    if path != INSPECT {
        return respond_extension_control_with(path, payload, call);
    }
    let display_offer = payload.remove(display::DISPLAY_OFFER_FIELD);
    let command = payload
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let mut args = extension_control_args("POST", path);
    args.insert("payload".to_owned(), Value::Object(payload));
    if enabled {
        // Generated here, outside the user payload and paired with exactly the
        // same resident reply. Never treat a public request field as permission.
        args.insert(
            REQUEST_FIELD.to_owned(),
            Value::String(terminal::VERSION.to_owned()),
        );
    }
    let answer = match call(Value::Object(args)) {
        Ok(answer) => answer,
        // Only Unavailable proves this call did not reach an evaluator. The
        // current edge has no inspection replay route, so report that specific
        // pre-dispatch failure; do not infer it from an arbitrary 404.
        Err(CallError::Unavailable) if enabled => {
            return Some((
                503,
                serde_json::json!({"error": "inspection_pre_dispatch_unavailable"}),
                true,
            ));
        }
        Err(CallError::Unavailable) => return None,
        Err(CallError::Raised(_) | CallError::NoAnswer) if enabled => {
            // The accepted inspection may have run. Do not expose the error
            // object or let a connection drop trigger a second evaluation.
            return Some((
                502,
                serde_json::json!({"error": "inspection_result_unavailable"}),
                true,
            ));
        }
        Err(CallError::Raised(_) | CallError::NoAnswer) => {
            return Some((DROPPED, Value::Null, false))
        }
    };
    let (status, mut body, no_store) = if answer.get(terminal::FIELD).is_some() {
        terminal::reply(&answer, &command, enabled).unwrap_or_else(|| {
            // This request already completed. A transport drop would make the
            // CLI repair and repeat the inspection. Return only a fixed error.
            (
                502,
                serde_json::json!({"error": "inspection_terminal_rejected"}),
                true,
            )
        })
    } else {
        reply(answer)
    };
    if status == 200 {
        if let (Some(Value::String(offer)), Some(body)) = (display_offer, body.as_object_mut()) {
            if let Some(plan) = display::inspection_body_plan(&offer, body) {
                body.insert(display::DISPLAY_PLAN_FIELD.to_owned(), Value::String(plan));
            }
        }
    }
    Some((status, body, no_store))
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

#[cfg(test)]
#[path = "daemon_edge_route_calls_terminal_tests.rs"]
mod terminal_tests;
