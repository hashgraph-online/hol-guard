//! Render an unavailable hook with or without a running resident.

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::claude_hook_bridge_render::py_strip;
use crate::policy_store::PolicySnapshotStore;

pub(crate) const CLI_FEATURE: &str = "native-hook-unavailable-event-v1";
pub(crate) const CLI_STRUCTURED_OUTAGE_FEATURE: &str =
    "native-hook-unavailable-structured-outage-v1";
pub(crate) const CLI_QUEUE_FAILURE_FEATURE: &str = "native-hook-review-queue-failure-v1";
pub(crate) const CLI_VERDICT_FEATURE: &str = "native-hook-unavailable-verdict-v1";
pub(crate) const CLI_DELIVERY_FEATURE: &str = "native-hook-availability-delivery-v1";
pub(crate) const CLI_AVAILABILITY_FEATURE: &str = "native-hook-availability-response-v1";
pub(crate) const FAILURE_REASON_FEATURE: &str = "hook-unavailable-failure-reason-v1";
pub(crate) const CLI_COMMAND: &str = "hook-unavailable-event";
const MAX_CLI_REQUEST_BYTES: usize = 64 * 1024;
const INVALID: &str = "native_hook_render_invalid";
/// Shown when the resident could not answer and is being restarted. The
/// action stays blocked; one retry usually reaches the restarted resident, so
/// the agent need not rewrite a command that did nothing wrong.
pub(crate) const UNAVAILABLE_REASON: &str =
    "HOL Guard could not check this action right now. Retry the same action once.";
const REPAIR_REASON: &str = "HOL Guard's native runtime is not running and could not be restarted. Run `hol-guard repair` in a terminal, then retry.";

#[derive(Deserialize)]
#[serde(untagged)]
enum Request {
    Event(CliRequest),
    Verdict(VerdictRequest),
    Availability(AvailabilityRequest),
    QueueFailure(QueueFailureRequest),
    Projection(ProjectionRequest),
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ProjectionRequest {
    OfflineAvailability {},
    StructuredDeliveryPlan {},
    ReviewRefreshPlan {},
    CliFailureDelivery {},
    ReviewPauseDelivery {},
    EvidenceDeliveryPlan {},
}

#[path = "hook_render_offline_availability.rs"]
mod offline;

#[path = "hook_render_worker_outage.rs"]
mod worker;

/// Only read-only renderers participate here. A foreign event stops the
/// exchange even if it omitted its response or claimed to record activity.
pub(crate) fn worker_outage(
    facts: &mut Value,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    if let Some(refresh) = facts.get("refresh") {
        let code = refresh["code"].as_str().ok_or(INVALID)?;
        let recording = refresh["recording"].as_bool().ok_or(INVALID)?;
        let event = facts["outage"].as_str().ok_or(INVALID)?;
        let policy = crate::hook_policy_fence_window_op::refresh_plan();
        let watch = policy["watch_delivery"][code][event][usize::from(recording)].is_string();
        let request = facts["fallback"].as_object_mut().ok_or(INVALID)?;
        request.remove("watch_continue");
        if watch {
            request.insert("watch_continue".into(), Value::Bool(true));
        }
    }
    let Some(attempt) = facts.get("outage_attempt") else {
        return render_worker_outage(facts, facts["outage"].as_str().ok_or(INVALID)?, call);
    };
    let payload = facts["fallback"]["payload"].as_object().ok_or(INVALID)?;
    let identity = crate::hook_payload_facts_op::availability_response(payload);
    let event = identity["event_name"].as_str().ok_or(INVALID)?;
    let document = render_worker_outage(facts, event, |mut step| {
        if step["op"] == "overlay" {
            step["event"] = identity["worker_event_name"].clone();
        }
        call(step)
    })?;
    if document.get("response").is_none() {
        return Ok(json!({}));
    }
    // Keep the write instruction outside the renderer's document. An
    // uncertain or already submitted call cannot be handed off again.
    let record =
        offline::activity_route(POST_ACTIVITY.contains(&event), attempt, &document) == "record";
    Ok(json!({"record": record, "document": document}))
}

fn render_worker_outage(
    facts: &Value,
    expected: &str,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let permission = Map::from_iter([("event".into(), json!("copilotPermissionRequest"))]);
    let canonical = crate::hook_payload_facts_op::availability_response(&permission);
    let event = if expected == crate::hook_payload_facts_op::runtime_event(&permission) {
        canonical["event_name"].as_str().ok_or(INVALID)?
    } else {
        expected
    };
    for renderer in ["resident", "standalone"] {
        let document = if renderer == "standalone"
            && facts.get("fallback").is_some()
            && facts["external_standalone"] != true
        {
            let bytes = serde_json::to_vec(&facts["fallback"]).map_err(|_| INVALID)?;
            if bytes.len() > MAX_CLI_REQUEST_BYTES {
                return Ok(json!({}));
            }
            serde_json::from_slice::<CliRequest>(&bytes)
                .ok()
                .and_then(|request| render_event(request).ok())
                .unwrap_or_default()
        } else {
            let step = if renderer == "resident" && facts.get("fallback").is_some() {
                worker::resident(facts)?
            } else {
                json!({"op":renderer})
            };
            call(step)?["value"].take()
        };
        match offline::outage_reply(
            !event.is_empty() && document["event_name"] == event,
            document.get("event_name").is_some(),
            document["response"].is_object(),
        ) {
            "accept" => return worker::settle(facts, event, document, call),
            "retry" => continue,
            _ => break,
        }
    }
    Ok(json!({}))
}

pub(crate) fn probe_action(probe: &Value) -> &'static str {
    let fields = probe["value"].as_object();
    overlay_action(
        fields.is_some_and(|map| !map.is_empty()),
        fields.is_some_and(|map| map.is_empty()),
        probe["status"] == "absent",
        probe["expired"] != false,
    )
}

fn overlay_action(nonempty: bool, empty: bool, absent: bool, expired: bool) -> &'static str {
    if nonempty {
        "withhold"
    } else if empty && !absent && !expired {
        "unchanged"
    } else {
        "offline"
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum QueueFailureRequest {
    ReviewQueueFailed { harness: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AvailabilityRequest {
    harness: String,
    event_name: String,
    reason: String,
    reason_code: String,
    prompt_reason: Option<String>,
    #[serde(default)]
    missing_worker: bool,
    #[serde(default)]
    delivery: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerdictRequest {
    harness: String,
    verdict: Map<String, Value>,
    approval_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CliRequest {
    harness: String,
    payload: Map<String, Value>,
    #[serde(default)]
    reason_code: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    failure_code: Option<String>,
    #[serde(default)]
    prompt_reason: Option<String>,
    #[serde(default)]
    watch_continue: bool,
    #[serde(default)]
    include_structured_outage: bool,
}

pub(crate) fn cli(input: &[u8]) -> Result<Value, String> {
    if input.len() > MAX_CLI_REQUEST_BYTES {
        return Err("hook_unavailable_event_request_too_large".to_owned());
    }
    let request = match serde_json::from_slice(input)
        .map_err(|_| "hook_unavailable_event_request_invalid")?
    {
        Request::Event(event) => event,
        Request::Projection(ProjectionRequest::EvidenceDeliveryPlan {}) => {
            return Ok(crate::hook_direct_evidence::delivery_plan());
        }
        Request::Projection(ProjectionRequest::OfflineAvailability {}) => {
            return offline::project();
        }
        Request::Projection(ProjectionRequest::ReviewPauseDelivery {}) => {
            return Ok(crate::hook_review_pause_op::delivery_plan());
        }
        Request::Projection(ProjectionRequest::CliFailureDelivery {}) => {
            return Ok(crate::hook_failure_op::offline_delivery());
        }
        Request::Projection(ProjectionRequest::ReviewRefreshPlan {}) => {
            return Ok(crate::hook_policy_fence_window_op::refresh_plan());
        }
        Request::Projection(ProjectionRequest::StructuredDeliveryPlan {}) => {
            return Ok(offline::structured_delivery_plan());
        }
        Request::QueueFailure(QueueFailureRequest::ReviewQueueFailed { harness }) => {
            return guard_command::hook_responses::fail_closed::review_queue_failed(&harness)
                .map(Value::Object)
                .map_err(str::to_owned);
        }
        Request::Verdict(request) => {
            return verdict_response(
                &request.harness,
                &request.verdict,
                request.approval_url.as_deref(),
            )
            .map(Value::Object)
            .map_err(str::to_owned);
        }
        Request::Availability(request) => {
            return render_availability(
                &request.harness,
                &request.event_name,
                &request.reason,
                &request.reason_code,
                request.prompt_reason.as_deref(),
                request.missing_worker,
                request.delivery,
            )
            .map(Value::Object)
            .map_err(str::to_owned);
        }
    };
    render_event(request)
}

fn render_event(request: CliRequest) -> Result<Value, String> {
    let mut params = Map::new();
    for (key, value) in [
        ("reason_code", request.reason_code),
        ("reason", request.reason),
        ("failure_code", request.failure_code),
        ("prompt_reason", request.prompt_reason),
    ] {
        if let Some(value) = value {
            params.insert(key.into(), Value::String(value));
        }
    }
    params.insert("watch_continue".into(), json!(request.watch_continue));
    let mut document = render(&request.harness, &request.payload, &params, None)?;
    if request.include_structured_outage {
        let event = document["event_name"].as_str().ok_or(INVALID)?;
        let outage = crate::hook_direct::pi::outage_overlay(&request.harness, event, None);
        attach_structured_outage(&mut document, outage)?;
    }
    Ok(Value::Object(document))
}

const PROJECTION: &str = "structured_outage";
const DELIVERY: &str = "structured_outage_response";

// The renderer and its packaged fallback admit exactly the same overlays.
fn outage_documents() -> [(&'static str, Map<String, Value>); 2] {
    [
        ("unchanged", Map::new()),
        (
            "withhold",
            crate::hook_direct::pi::outage_overlay("pi", "PostToolUse", None),
        ),
    ]
}

pub(super) fn attach_structured_outage(
    document: &mut Map<String, Value>,
    outage: Map<String, Value>,
) -> Result<(), &'static str> {
    let mut delivery = document
        .get("response")
        .and_then(Value::as_object)
        .ok_or(INVALID)?
        .clone();
    if !outage.is_empty()
        && !outage_documents()
            .iter()
            .any(|(_, allowed)| allowed == &outage)
    {
        return Err(INVALID);
    }
    delivery.extend(outage.clone());
    document.insert(DELIVERY.to_owned(), Value::Object(delivery));
    document.insert(PROJECTION.to_owned(), Value::Object(outage));
    Ok(())
}

pub(crate) fn verdict_response(
    harness: &str,
    verdict: &Map<String, Value>,
    approval_url: Option<&str>,
) -> Result<Map<String, Value>, &'static str> {
    let redacted = approval_url.filter(|url| !url.is_empty()).and_then(|url| {
        let reason = py_strip(verdict.get("reason")?.as_str()?);
        reason.contains(url).then(|| {
            let mut redacted = verdict.clone();
            redacted.insert(
                "reason".to_owned(),
                Value::String(crate::native_review_link::without_raw_url(reason, url)),
            );
            redacted
        })
    });
    guard_command::hook_responses::fail_closed::verdict_response(
        harness,
        redacted.as_ref().unwrap_or(verdict),
    )
    .map_err(|_| INVALID)
}

pub(super) fn availability_harness_response(
    harness: &str,
    params: &Map<String, Value>,
) -> Result<Map<String, Value>, &'static str> {
    let event = params
        .get("event_name")
        .and_then(Value::as_str)
        .ok_or(INVALID)?;
    let reason = params
        .get("reason")
        .and_then(Value::as_str)
        .ok_or(INVALID)?;
    let reason_code = params
        .get("reason_code")
        .and_then(Value::as_str)
        .ok_or(INVALID)?;
    let prompt_reason = params.get("prompt_reason").and_then(Value::as_str);
    render_availability(
        harness,
        event,
        reason,
        reason_code,
        prompt_reason,
        params.get("missing_worker") == Some(&Value::Bool(true)),
        params.get("delivery") == Some(&Value::Bool(true)),
    )
}

fn render_availability(
    harness: &str,
    event: &str,
    reason: &str,
    reason_code: &str,
    prompt_reason: Option<&str>,
    missing_worker: bool,
    delivery: bool,
) -> Result<Map<String, Value>, &'static str> {
    let mut response = guard_command::hook_responses::fail_closed::response(
        harness,
        event,
        reason,
        reason_code,
        prompt_reason,
    )
    .map_err(|_| INVALID)?;
    if missing_worker {
        let outage = crate::hook_direct::pi::outage_overlay(harness, event, None);
        if delivery {
            response.extend(outage);
            return Ok(Map::from_iter([(
                "delivery".to_owned(),
                Value::Object(response),
            )]));
        }
        response.insert("structured_outage".to_owned(), Value::Object(outage));
    }
    Ok(response)
}

pub(super) fn render(
    harness: &str,
    payload: &Map<String, Value>,
    params: &Map<String, Value>,
    store: Option<&PolicySnapshotStore>,
) -> Result<Map<String, Value>, &'static str> {
    let availability = crate::hook_payload_facts_op::availability_response(payload);
    let event = availability["event_name"].as_str().ok_or(INVALID)?;
    let permission = availability["permission_request"] == Value::Bool(true);
    let response = response(harness, event, permission, params)?;
    let post_tool_activity = POST_ACTIVITY.contains(&event);
    let activity_recorded = if params.get("record_pre_tool_activity") == Some(&Value::Bool(true))
        && event == "PreToolUse"
    {
        store
            .and_then(|store| {
                let home =
                    crate::resident_state::private_root_for_state_base(store.state_base()).ok()?;
                let record = json!({
                    "event": event,
                    "harness": harness,
                    "payload": payload,
                    "harness_response": response.clone(),
                });
                crate::hook_evidence_writer_op::record_direct(&home, |writer| {
                    crate::edge_receipt::submit_activity(writer, &record)
                })
            })
            .unwrap_or(false)
    } else if params.get("record_post_tool_activity") == Some(&Value::Bool(true))
        && post_tool_activity
    {
        store
            .and_then(|store| {
                let home =
                    crate::resident_state::private_root_for_state_base(store.state_base()).ok()?;
                crate::hook_evidence_writer_op::record_direct(&home, |writer| {
                    crate::edge_receipt::queue_post_tool_activity(writer, harness, event, payload)
                })
            })
            .unwrap_or(false)
    } else {
        false
    };
    Ok(Map::from_iter([
        ("event_name".to_owned(), Value::String(event.to_owned())),
        ("response".to_owned(), response),
        (
            "watch_continue".to_owned(),
            Value::Bool(watch_continues(event, params)),
        ),
        (
            "activity_recorded".to_owned(),
            Value::Bool(activity_recorded),
        ),
        (
            "post_tool_activity_pending".to_owned(),
            Value::Bool(post_tool_activity && !activity_recorded),
        ),
    ]))
}

const POST_ACTIVITY: &[&str] = &["PostToolUse", "PostToolUseFailure"];

/// Dispatch failed before an edge arrived. Share the outage renderer's
/// ownership rule without attributing a skipped send to the resident.
pub(crate) fn dispatch_outage(event: &str, uncertain: bool, submitted: bool) -> Value {
    let attempt = json!({"$uncertain":uncertain,"$submitted":submitted});
    let record =
        offline::activity_route(POST_ACTIVITY.contains(&event), &attempt, &Value::Null) == "record";
    json!({"unavailable":true, "reason_code":unavailable_code(event), "record":record})
}

fn unavailable_code(event: &str) -> &'static str {
    match event {
        "PreToolUse" => "native_pre_tool_unavailable",
        "PostToolUse" => "native_post_tool_unavailable",
        _ => "native_hook_event_unavailable",
    }
}

fn watch_continues(event: &str, params: &Map<String, Value>) -> bool {
    event == "PreToolUse" && params.get("watch_continue") == Some(&Value::Bool(true))
}

fn response(
    harness: &str,
    event: &str,
    permission: bool,
    params: &Map<String, Value>,
) -> Result<Value, &'static str> {
    let normalized_harness = py_strip(harness).to_lowercase().replace('_', "-");
    if permission {
        if normalized_harness == "claude-code" {
            return Ok(json!({
                "guard_permission_passthrough": true,
                "hookSpecificOutput": {"hookEventName": "PermissionRequest"},
            }));
        }
        if let Some(reply) = crate::hook_direct::lifecycle::passthrough_permission_response(
            &normalized_harness,
            "PermissionRequest",
        ) {
            return Ok(reply);
        }
    }
    if watch_continues(event, params) {
        let reason_code = params
            .get("reason_code")
            .and_then(Value::as_str)
            .unwrap_or("native_hook_event_unavailable");
        return Ok(Value::Object(
            guard_command::hook_responses::recording_only_pre_tool(
                harness,
                reason_code,
                crate::hook_policy_fence_window_op::WATCH_REASON,
            ),
        ));
    }
    let restart_refused = params.get("failure_code").and_then(Value::as_str)
        == Some(crate::managed_resident::RESTART_CIRCUIT_OPEN);
    let reason = params
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or(if restart_refused {
            REPAIR_REASON
        } else {
            UNAVAILABLE_REASON
        });
    let reason_code = params
        .get("reason_code")
        .and_then(Value::as_str)
        .unwrap_or_else(|| unavailable_code(event));
    let prompt_reason = params
        .get("prompt_reason")
        .and_then(Value::as_str)
        .or_else(|| restart_refused.then_some(reason));
    guard_command::hook_responses::fail_closed::response(
        harness,
        event,
        reason,
        reason_code,
        prompt_reason,
    )
    .map(Value::Object)
    .map_err(|_| INVALID)
}

#[cfg(test)]
#[path = "hook_render_unavailable_event_tests.rs"]
mod tests;
