//! Native decisions for hook review retries.

use std::io::Read;

use serde_json::{json, Value};

use crate::resident_protocol::encode_response;

use super::{
    plan_wait, register_attempt, HookPolicyFenceWindowRequestV1, CONTROL_BINDING_REFRESH_ERROR,
    CONTROL_MUTATION_REFRESH_ERROR, POLICY_SOURCE_FENCE_ERROR, REQUEST_SCHEMA, RESULT_SCHEMA,
    SNAPSHOT_NOT_CURRENT_ERROR,
};

pub(super) fn evaluate(request: &HookPolicyFenceWindowRequestV1) -> Result<Vec<u8>, String> {
    let decision = review_retry_decision(request, false)
        .ok_or_else(|| "hook_policy_fence_window_review_payload_invalid".to_owned())?;
    if let Some(attempt_budget_ms) = decision["poll"]["attempt_budget_ms"].as_u64() {
        register_attempt(request, attempt_budget_ms);
    }
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "decision": decision,
        },
    }))
}

pub(super) fn evaluate_binding(
    request: &HookPolicyFenceWindowRequestV1,
) -> Result<Vec<u8>, String> {
    let bound = match request.fenced {
        Some(true) => true,
        Some(false) | None => {
            request.binding_before.is_some()
                && request.binding_after.is_some()
                && request.binding_before == request.binding_after
        }
    };
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "binding": {"bound": bound},
        },
    }))
}

/// Decide whether to republish a rejected binding when the resident does not
/// support the review planner. This command never registers a fence attempt.
pub(crate) fn run_refresh_command(reader: impl Read) -> Result<Vec<u8>, String> {
    const MAX_REQUEST_BYTES: u64 = 8 * 1024;
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "hook_review_refresh_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("hook_review_refresh_request_too_large".to_owned());
    }
    let request: HookPolicyFenceWindowRequestV1 = serde_json::from_slice(&bytes)
        .map_err(|_| "hook_review_refresh_request_invalid".to_owned())?;
    if request.schema != REQUEST_SCHEMA {
        return Err("hook_review_refresh_request_invalid".to_owned());
    }
    let decision =
        review_retry_decision(&request, true).unwrap_or_else(|| json!({"decision": "unavailable"}));
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "decision": decision,
        },
    }))
}

const ADMISSION_EVENTS: [&str; 2] = ["PreToolUse", "UserPromptSubmit"];

pub(super) fn eligible(bound: bool, recording: bool, event: Option<&str>) -> bool {
    bound && !recording && event.is_some_and(|name| ADMISSION_EVENTS.contains(&name))
}

fn transport() -> Value {
    let admission = crate::resident_hook_handoff::project_routes(
        &[
            ("bound", json!([true])),
            ("recording", json!([true])),
            ("event", json!(ADMISSION_EVENTS)),
        ],
        &mut json!({}),
        |row| {
            if eligible(
                row["bound"] == true,
                row["recording"] == true,
                row["event"].as_str(),
            ) {
                "review_enter"
            } else {
                "skip"
            }
        },
    );
    json!({
        "admission": admission,
        "request": REQUEST_SCHEMA,
        "result": RESULT_SCHEMA,
        "timeout_ms": super::POLL_MS,
        "cleanup": ["leave", "review_leave"],
        "features": {
            "enter": super::HOOK_POLICY_FENCE_WINDOW_WRITE_FEATURE,
            "leave": super::HOOK_POLICY_FENCE_WINDOW_WRITE_FEATURE,
            "wait": super::HOOK_POLICY_FENCE_WINDOW_WAIT_FEATURE,
            "review_enter": super::HOOK_REVIEW_FENCE_FEATURE,
            "review_leave": super::HOOK_REVIEW_FENCE_FEATURE,
            "review_decide": super::HOOK_REVIEW_FENCE_FEATURE,
            "review_post_tool_decide": super::POST_TOOL_REVIEW_REFRESH_FEATURE
        },
        "actions": {"PostToolUse": "review_post_tool_decide"},
        "default": "review_decide",
        "diagnostic": ["review_post_tool_decide"],
        "planner": {
            "actions": ["review_decide", "review_post_tool_decide"],
            "feature": super::REVIEW_REFRESH_FEATURE, "command": super::REVIEW_REFRESH_COMMAND,
            "limit": 4096, "required": {"refresh": "replacement_mode"}
        },
        "lease": super::lease_command::transport(),
        "busy": POLICY_SOURCE_FENCE_ERROR,
        "pending": "native_policy_update_in_progress",
        "reason": crate::hook_policy_admission_op::reason(Some(POLICY_SOURCE_FENCE_ERROR), 0)
    })
}
const CONTROL_ERRORS: [&str; 2] = [
    CONTROL_BINDING_REFRESH_ERROR,
    CONTROL_MUTATION_REFRESH_ERROR,
];

pub(crate) fn replacement_mode(failure: &str) -> Option<&'static str> {
    match failure {
        SNAPSHOT_NOT_CURRENT_ERROR => Some("any_acknowledged"),
        code if CONTROL_ERRORS.contains(&code) => Some("enforce"),
        _ => None,
    }
}

pub(crate) fn accepts(mode: &str, enforcing: bool) -> bool {
    match mode {
        "any_acknowledged" => true,
        "enforce" => enforcing,
        _ => false,
    }
}

// The worker can lose its RPC budget on rejection. Classify the failure
// identically before a live retry and in the packaged callback.
pub(crate) fn rejection(
    event: &str,
    failure: &str,
    snapshot: Option<bool>,
) -> Option<&'static str> {
    if ADMISSION_EVENTS.contains(&event) {
        if failure == POLICY_SOURCE_FENCE_ERROR {
            return Some("fence");
        }
        return accepts(replacement_mode(failure)?, snapshot?).then_some("refresh");
    }
    (event == "PostToolUse" && failure == SNAPSHOT_NOT_CURRENT_ERROR && snapshot.is_some())
        .then_some("post")
}

// Admission has its own fence and refresh loop. Only a resident post-tool
// rejection may restart dispatch here, and only on the first attempt.
fn dispatch_route(route: &str, direct: bool, refreshed: bool) -> Option<&str> {
    match route {
        "fence" | "refresh" => Some(route),
        "post" if !direct && !refreshed => Some(route),
        _ => None,
    }
}

fn dispatch_attempts() -> [Value; 2] {
    [false, true].map(|refreshed| {
        let mut routes = json!({});
        for route in ["fence", "refresh", "post"] {
            let pair = [false, true].map(|direct| dispatch_route(route, direct, refreshed));
            routes[route] = json!(pair);
        }
        routes
    })
}

fn worker_rejections() -> Value {
    let mut routes = json!({});
    for event in ADMISSION_EVENTS.into_iter().chain(["PostToolUse"]) {
        for code in CONTROL_ERRORS
            .into_iter()
            .chain([SNAPSHOT_NOT_CURRENT_ERROR, POLICY_SOURCE_FENCE_ERROR])
        {
            let row = [None, Some(false), Some(true)].map(|state| rejection(event, code, state));
            if row.iter().any(Option::is_some) {
                routes[event][code] = json!(row);
            }
        }
    }
    routes
}

/// The discarded binding and its replacement must both satisfy the mode.
/// Package the same rules for callbacks that have exhausted their RPC budget.
pub(crate) fn refresh_plan() -> Value {
    let mut modes = serde_json::Map::new();
    for code in CONTROL_ERRORS
        .into_iter()
        .chain([SNAPSHOT_NOT_CURRENT_ERROR])
    {
        modes.insert(code.to_owned(), json!(replacement_mode(code)));
    }
    let accepted = ["any_acknowledged", "enforce"]
        .into_iter()
        .map(|mode| {
            (
                mode.to_owned(),
                json!([accepts(mode, false), accepts(mode, true)]),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    json!({
        "transport": transport(),
        "rejections": worker_rejections(),
        "dispatch_attempts": dispatch_attempts(),
        "post_tool_error": SNAPSHOT_NOT_CURRENT_ERROR,
        "watch_continue": [SNAPSHOT_NOT_CURRENT_ERROR],
        "watch_delivery": {
            (SNAPSHOT_NOT_CURRENT_ERROR): {
                "PreToolUse": [null, WATCH_REASON],
            }
        },
        "modes": modes,
        "accepted": accepted,
    })
}

pub(crate) const WATCH_REASON: &str = "Watch recorded this action without stopping it.";

fn review_retry_decision(
    request: &HookPolicyFenceWindowRequestV1,
    legacy_refresh_only: bool,
) -> Option<Value> {
    let failure = request.failure_code.as_deref()?;
    let event = request.event_name.as_deref().unwrap_or_default();
    // Earlier admission planners can acquire their first enforcing ACK.
    let legacy_pre_admission = legacy_refresh_only && request.action == "review_decide";
    let snapshot = if legacy_pre_admission {
        Some(true)
    } else {
        request
            .snapshot_present
            .then_some(request.snapshot_enforcing)
    };
    let route = rejection(event, failure, snapshot)
        .and_then(|route| dispatch_route(route, false, request.refreshed_once));
    if !legacy_refresh_only && request.action == "review_decide" && route == Some("fence") {
        let poll = plan_wait(
            request.elapsed_ms.unwrap_or(8_000),
            request.remaining_ms.unwrap_or(0),
        );
        return Some(json!({
            "decision": "wait",
            "poll": poll,
        }));
    }
    Some(refresh_decision(
        failure,
        &request.action,
        route,
        request.publisher_enabled,
        request.refreshed_once,
        request.remaining_ms.unwrap_or(0),
        request.generation,
    ))
}

pub(crate) fn refresh_decision(
    failure: &str,
    action: &str,
    route: Option<&str>,
    publisher: bool,
    refreshed: bool,
    remaining_ms: u64,
    generation: Option<i64>,
) -> Value {
    let can_refresh = publisher
        && remaining_ms > 0
        && match (action, route) {
            ("review_decide", Some("refresh")) => !refreshed,
            ("review_post_tool_decide", Some("post")) => true,
            _ => false,
        };
    if let Some(replacement_mode) = replacement_mode(failure).filter(|_| can_refresh) {
        return json!({
            "decision": "refresh",
            "generation": generation,
            "replacement_mode": replacement_mode,
        });
    }
    json!({"decision": "unavailable"})
}

#[cfg(test)]
mod tests {
    use super::{evaluate_binding, run_refresh_command, HookPolicyFenceWindowRequestV1};
    use serde_json::{json, Value};

    fn request(before: Value, after: Value) -> HookPolicyFenceWindowRequestV1 {
        serde_json::from_value(json!({
            "schema": "guard-hook-policy-fence-window-request.v1",
            "request_id": "review-binding",
            "guard_home": "/synthetic/review-binding",
            "action": "review_bind",
            "fenced": false,
            "binding_before": before,
            "binding_after": after,
        }))
        .expect("valid review-binding request")
    }

    #[test]
    fn binding_requires_an_unchanged_unleased_token() {
        let same = request(
            json!([1, "committed", "digest-a"]),
            json!([1, "committed", "digest-a"]),
        );
        let changed = request(
            json!([1, "committed", "digest-a"]),
            json!([2, "committed", "digest-b"]),
        );
        let first: Value = serde_json::from_slice(&evaluate_binding(&same).unwrap()).unwrap();
        let second: Value = serde_json::from_slice(&evaluate_binding(&changed).unwrap()).unwrap();
        assert_eq!(first["result"]["binding"], json!({"bound": true}));
        assert_eq!(second["result"]["binding"], json!({"bound": false}));
    }

    #[test]
    fn standalone_refresh_only_retries_pre_admission_or_superseded_post_tool() {
        let mut request = json!({
            "schema": "guard-hook-policy-fence-window-request.v1",
            "request_id": "review-retry",
            "guard_home": "/synthetic/review-refresh",
            "action": "review_decide",
            "event_name": "PreToolUse",
            "failure_code": "native_command_control_authority_not_current",
            "remaining_ms": 100,
            "publisher_enabled": true,
        });
        let decision = |request: &Value| {
            let bytes = serde_json::to_vec(request).unwrap();
            let reply = run_refresh_command(bytes.as_slice()).unwrap();
            let reply: Value = serde_json::from_slice(&reply).unwrap();
            assert_eq!(reply["result"]["request_id"], request["request_id"]);
            reply["result"]["decision"]["decision"].clone()
        };
        assert_eq!(decision(&request), "refresh");
        request["failure_code"] = json!("native_business_source_mutation_in_progress");
        assert_eq!(decision(&request), "unavailable");
        request["failure_code"] = json!("native_command_control_authority_not_current");
        request["action"] = json!("review_post_tool_decide");
        request["event_name"] = json!("PostToolUse");
        request["snapshot_present"] = json!(true);
        assert_eq!(decision(&request), "unavailable");
        request["failure_code"] = json!("native_policy_snapshot_not_current");
        assert_eq!(decision(&request), "refresh");
        request["refreshed_once"] = json!(true);
        assert_eq!(decision(&request), "unavailable");
        request["refreshed_once"] = json!(false);
        request["remaining_ms"] = json!(0);
        assert_eq!(decision(&request), "unavailable");
    }
}
