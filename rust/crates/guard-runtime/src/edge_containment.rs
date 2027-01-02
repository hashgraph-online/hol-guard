//! The containment rewrite, answered in the edge.
//!
//! A `PreToolUse` the edge routes to the sink is rewritten into Guard's
//! contained execution sink by `containment_rewrite`. When the daemon sends
//! the argv that starts Guard's CLI (`containment_sink`), the edge asks that
//! rewrite itself, with the facts the daemon would have sent, so the daemon
//! makes one resident call instead of two. The workspace, home and Guard
//! home are the envelope's source.
//!
//! Cursor's route probe is answered the same way, with the response the
//! daemon's `cursor_shell_route` render gives for the edge: the sink command
//! for a call the sink takes, and the plain allow for any other, since
//! `beforeShellExecution` still reviews the call that runs.
//!
//! The rewrite never changes the result or the receipt: a call the sink
//! takes comes back as the routed allow (`routed`), and any other keeps its
//! receipt (`kept`). A rewrite that fails is not answered, and the daemon
//! answers a sink route the edge did not mark with the host outage
//! response.

use guard_contracts::{ContainmentRewriteInputsV1, GuardHookEdgeResultV2, GuardHookEnvelopeV2};
use serde_json::{json, Map, Value};

use crate::hook_decision_containment_rewrite::containment_rewrite_with;
use crate::hook_decision_containment_rewrite::routed_shape;
use crate::hook_decision_containment_route::host_platform;
use crate::hook_direct::contained::NativeSink;

/// `containment_rewrite` when `harness_response` runs the call in the sink.
pub(super) const ROUTED: &str = "routed";
/// `containment_rewrite` when the receipt stands.
pub(super) const KEPT: &str = "kept";
const SINK_ROUTE: &str = "sink";
const CURSOR: &str = "cursor";
const OPENCODE: &str = "opencode";
const ROUTED_REASON: &str = "native_contained_execution_routed";
/// A review pauses for approval before any containment step.
const REVIEW_ACTIONS: [&str; 2] = ["review", "require-reapproval"];

/// Answers `edge.containment_rewrite`, replacing its `harness_response` with
/// the routed allow when the sink takes the call.
pub(super) fn attach(envelope: &GuardHookEnvelopeV2, edge: &mut GuardHookEdgeResultV2) {
    let route = edge.containment_route.as_deref().unwrap_or("none");
    let custom_block = edge
        .local_cli_rule
        .as_ref()
        .is_some_and(|rule| rule.blocked);
    // The checked block is already final. A probe must never replace it.
    if !custom_block {
        if let Some(answer) = cursor_probe(
            envelope,
            &edge.harness,
            &edge.event_name,
            route,
            &edge.result,
            &mut edge.harness_response,
        ) {
            edge.containment_rewrite = Some(answer.to_owned());
            prove_routed_shape(envelope, edge);
            return;
        }
    }
    edge.containment_rewrite = rewrite(
        envelope,
        &edge.harness,
        route,
        &edge.result,
        custom_block,
        &mut edge.harness_response,
        crate::hook_direct::contained::native_sink,
    )
    .map(str::to_owned);
    prove_routed_shape(envelope, edge);
}

/// Every edge route, including Cursor's probe path, carries the same Rust
/// proof before the `routed` marker reaches a transport adapter.
fn prove_routed_shape(envelope: &GuardHookEnvelopeV2, edge: &mut GuardHookEdgeResultV2) {
    if edge.containment_rewrite.as_deref() != Some(ROUTED) {
        return;
    }
    let Some(original) = envelope
        .raw_payload
        .as_object()
        .and_then(|payload| first(payload, &["tool_input", "toolInput"]))
        .and_then(Value::as_object)
    else {
        edge.containment_rewrite = Some(KEPT.to_owned());
        edge.harness_response = None;
        return;
    };
    if !edge
        .harness_response
        .as_ref()
        .is_some_and(|response| routed_shape(response, original))
    {
        edge.containment_rewrite = Some(KEPT.to_owned());
        edge.harness_response = None;
    }
}

/// The edge's rewrite of a sink-routed `PreToolUse`, replacing
/// `harness_response` with the routed allow when the sink takes the call.
/// A custom block or a review answers the call first, so its receipt stands.
/// `None` when the daemon sent no sink argv, the call is not routed to the
/// sink, or the rewrite fails. A call `native` reproduces runs in the
/// runtime's own sink.
fn rewrite(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    route: &str,
    result: &Value,
    custom_block: bool,
    harness_response: &mut Option<Value>,
    native: NativeSink,
) -> Option<&'static str> {
    let sink = envelope.containment_sink.as_ref()?;
    let minimum_action = result.get("minimum_action").and_then(Value::as_str);
    if route != SINK_ROUTE || envelope.recording_only {
        return None;
    }
    if custom_block || minimum_action.is_some_and(|action| REVIEW_ACTIONS.contains(&action)) {
        return Some(KEPT);
    }
    let (Some(rendered), Some(payload)) = (
        harness_response.as_ref().and_then(Value::as_object),
        envelope.raw_payload.as_object(),
    ) else {
        return Some(KEPT);
    };
    let inputs = inputs(envelope, harness, payload, rendered, &sink.sink_command);
    // Cursor's shell check admits the runtime's sink only for a probe its
    // own scope routes, so any other Cursor call keeps Guard's sink.
    let native = (harness != CURSOR).then_some(native);
    match containment_rewrite_with(&inputs, native).ok()?.response {
        Some(routed) => {
            *harness_response = Some(routed);
            Some(ROUTED)
        }
        None => Some(KEPT),
    }
}

/// The edge's answer to Cursor's route probe for a call it routes to the
/// sink: the sink command (`routed`) or the plain allow (`kept`) the daemon's
/// `cursor_shell_route` render would give, in place of `harness_response`.
/// `None` when the daemon sent no sink argv or the call is not the probe.
fn cursor_probe(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    event_name: &str,
    route: &str,
    result: &Value,
    harness_response: &mut Option<Value>,
) -> Option<&'static str> {
    let sink = envelope.containment_sink.as_ref()?;
    if harness != CURSOR || route != SINK_ROUTE {
        return None;
    }
    let reviewed = json!({
        "harness": CURSOR,
        "event_name": event_name,
        "containment_route": route,
        "result": result,
    });
    let response = crate::hook_direct::cursor::edge_probe_answer(
        envelope.raw_payload.as_object()?,
        &reviewed,
        &envelope.source,
        &sink.sink_command,
        sink.native_sink,
        envelope.recording_only,
    )?;
    let routed = response.get("reason_code").and_then(Value::as_str) == Some(ROUTED_REASON);
    *harness_response = Some(response);
    Some(if routed { ROUTED } else { KEPT })
}

/// The facts the daemon sends `containment_rewrite`: the call from the
/// payload, the receipt as the harness would read it, and the source.
fn inputs(
    envelope: &GuardHookEnvelopeV2,
    harness: &str,
    payload: &Map<String, Value>,
    rendered: &Map<String, Value>,
    sink_command: &[String],
) -> ContainmentRewriteInputsV1 {
    let payload_text = |names: &[&str]| {
        first(payload, names)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let payload_value = |names: &[&str]| first(payload, names).cloned().unwrap_or(Value::Null);
    let rendered_text = |name: &str| {
        rendered
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    ContainmentRewriteInputsV1 {
        harness: harness.to_owned(),
        platform: host_platform().to_owned(),
        // OpenCode's plugin, unlike the harness, applies the rewrite, and
        // says so on each call it rewrites.
        bridge: harness == OPENCODE && crate::hook_payload_facts_op::applies_updated_input(payload),
        receipt_only: crate::hook_payload_facts_op::receipt_only(payload),
        event_name: payload_text(&["hook_event_name", "hookEventName"]),
        tool_name: payload_text(&["tool_name", "toolName"]),
        tool_input: payload_value(&["tool_input", "toolInput"]),
        decision: rendered_text("decision"),
        policy_action: rendered_text("policy_action"),
        reason_code: rendered_text("reason_code"),
        required_execution_profile: rendered_text("required_execution_profile"),
        reason: rendered_text("reason"),
        command_binding_digest: rendered_text("command_binding_digest"),
        observe_mode: rendered.get("observe_mode") == Some(&Value::Bool(true)),
        workspace: envelope.source.cwd.clone(),
        session_id: payload_value(&["session_id", "sessionId"]),
        tool_call_id: payload_value(&["tool_call_id", "toolCallId", "tool_use_id"]),
        guard_home: envelope.source.guard_home.clone(),
        home: envelope.source.home_dir.clone(),
        sink_command: sink_command.to_vec(),
    }
}

/// The first of `names` the payload holds, as a chained `get` reads it.
fn first<'a>(payload: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| payload.get(*name))
}

#[cfg(all(test, unix))]
#[path = "edge_containment_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "edge_containment_watch_tests.rs"]
mod watch_tests;
