//! Choose the daemon's remaining work once, after the resident has answered.
//! The client owns this projection so an older resident sees its original wire.

use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-hook-edge-handoff-v1";
pub(crate) const QUEUE_FEATURE: &str = "native-hook-queue-delivery-v1";
pub(crate) const EXACT_FEATURE: &str = "native-hook-exact-completion-v1";
pub(crate) const COMPLETION_FEATURE: &str = "native-hook-completion-fields-v1";
pub(crate) const EVIDENCE_FEATURE: &str = "native-hook-evidence-cursor-v1";
pub(crate) const COMMAND: &str = "hook-edge-handoff";
const INVALID: &str = "native_hook_edge_invalid_response";
const PREFIX: &[u8] = br#"{"schema":"guard-hook-edge-client.v1","#;
const MARKER: &[u8] = br#""worker_handoff":true,"#;
const QUEUE_MARKER: &[u8] = br#""queue_delivery":true,"#;

pub(crate) struct Plan {
    pub(crate) payload: Vec<u8>,
    recording: bool,
    workspace: bool,
    queue_delivery: bool,
}

pub(crate) fn prepare(bytes: &[u8]) -> Result<Option<Plan>, String> {
    let Some(rest) = bytes
        .strip_prefix(PREFIX)
        .and_then(|s| s.strip_prefix(MARKER))
    else {
        return Ok(None);
    };
    // Strip only the client flag. Preserve identity, numeric spelling, source
    // bindings and the order used by the evidence transport across retries.
    let request = crate::strict_json_value(bytes)?;
    if request.get("operation").is_some() {
        return Err("native_request_schema_unsupported".into());
    }
    let stripped = rest.strip_prefix(QUEUE_MARKER);
    Ok(Some(Plan {
        queue_delivery: stripped.is_some(),
        payload: [PREFIX, stripped.unwrap_or(rest)].concat(),
        recording: request["recording_only"] == true,
        workspace: !request["source"]["cwd"].is_null(),
    }))
}

impl Plan {
    pub(crate) fn project(&self, reply: Vec<u8>) -> Result<Vec<u8>, String> {
        let edge = crate::strict_json_value(&reply)?;
        if edge["schema"] != "guard-hook-edge-result.v2" || edge["event_name"] != "PreToolUse" {
            return Ok(reply);
        }
        if edge.get("worker_handoff").is_some() || edge.get("queue_delivery").is_some() {
            return Err(INVALID.into());
        }
        let route = route(&edge, self.recording, self.workspace);
        let mut answer = br#"{"worker_handoff":""#.to_vec();
        answer.extend_from_slice(route.as_bytes());
        answer.extend_from_slice(br#"","#);
        if self.queue_delivery && route == "approval" {
            let delivery = queue_delivery(edge["harness"].as_str().ok_or(INVALID)?);
            answer.extend_from_slice(br#""queue_delivery":"#);
            answer.extend_from_slice(delivery.to_string().as_bytes());
            answer.push(b',');
        }
        answer.extend_from_slice(reply.strip_prefix(b"{").ok_or(INVALID)?);
        if answer.len() > crate::MAX_NATIVE_RESPONSE_BYTES {
            return Err("native_response_too_large".into());
        }
        Ok(answer)
    }
}

const CHANNELS: [(&str, &str); 2] = [("claude-code", "notice"), ("codex", "live_wait")];
const ORDINARY: &str = "ordinary";
const NOTICE_RESERVE_MS: u64 = 1000;
const MAX_NOTICE_RESERVE_MS: u64 = 60_000;

// Only the queue transaction may use a live wait payload or notice key.
// Reserve a second for the write on both sides of the optional key read.
fn queue_delivery(harness: &str) -> Value {
    let name = guard_command::hook_responses::canonical_hook_harness(harness);
    let channel = CHANNELS
        .iter()
        .find_map(|&(host, channel)| (name == host).then_some(channel))
        .unwrap_or(ORDINARY);
    json!({"harness": harness, "channel": channel, "notice_reserve_ms": NOTICE_RESERVE_MS})
}

/// A stamp is optional for older clients. A conflicting stamp must never
/// be treated as absent, even when the caller has time to query the store.
pub(crate) fn checked_delivery(facts: &Value) -> Option<Value> {
    let harness = facts["harness"].as_str()?;
    let mut expected = queue_delivery(harness);
    let stamp = facts.get("stamp")?;
    if stamp.is_null() {
        return (facts["expired"] == false).then_some(expected);
    }
    let reserve = stamp["notice_reserve_ms"].as_u64()?;
    if stamp["harness"] != harness
        || stamp["channel"] != expected["channel"]
        || !(1..=MAX_NOTICE_RESERVE_MS).contains(&reserve)
    {
        return None;
    }
    expected["notice_reserve_ms"] = json!(reserve);
    Some(expected)
}

const REASON: &str = "reason";
const SETUP_REASON: &str = "setup_reason";
const QUEUED_FIELDS: &str = "verdict_fields";

fn setup_fields(setup: &Value) -> Option<Value> {
    setup[SETUP_REASON]
        .as_str()
        .map(|reason| json!({(REASON): reason}))
}

pub(crate) fn stamp_setup(setup: &mut Value) {
    if let Some(fields) = setup_fields(setup) {
        setup[QUEUED_FIELDS] = fields;
    }
}

/// A readback can change one presentation field, never the decision or link.
/// A missing legacy stamp may be reconstructed. A conflicting stamp cannot.
fn completion_transport() -> Value {
    json!({
        "feature": COMPLETION_FEATURE, "command": COMMAND,
        "queued_review": {
            "timeout_ms": 1000,
            "source":"connector_setup", "input":SETUP_REASON, "stamp":QUEUED_FIELDS,
            "output":REASON, "type":"string"
        },
        "transition": {
            "timeout_ms": 4000,
            "source":"transition_hook_observation", "input":"observation", "wrapper":"transition",
            "output":crate::transition_hook_observation::RESPONSE_FIELD, "type":"object"
        }
    })
}

/// A selected older client cannot project the route in process. The bundled
/// helper needs only the decision stamps, never the tool payload or store.
pub(crate) fn legacy(bytes: &[u8]) -> Result<Value, String> {
    let input = crate::strict_json_value(bytes)?;
    if let Some(cursor) = input.get("evidence_cursor") {
        if input.as_object().map(|fields| fields.len()) != Some(1) {
            return Err(INVALID.into());
        }
        return crate::hook_direct_evidence::legacy_observation(cursor)
            .ok_or_else(|| INVALID.to_owned());
    }
    if let Some(harness) = input.get("queue_harness") {
        if input.as_object().map(|fields| fields.len()) != Some(1) {
            return Err(INVALID.into());
        }
        return Ok(queue_delivery(harness.as_str().ok_or(INVALID)?));
    }
    if let Some(completion) = input.get("completion_fields") {
        // Return only fields to add to an already checked reply. Never take a
        // decision, action or link from a connector or transition stamp.
        let mut fields = json!({});
        match completion["kind"].as_str() {
            Some("queued_review") => {
                fields = setup_fields(completion).unwrap_or(fields);
            }
            Some("transition") => {
                crate::transition_hook_observation::attach(
                    &mut fields,
                    completion.get("transition"),
                );
            }
            _ => return Err(INVALID.into()),
        }
        return Ok(json!({"fields": fields}));
    }
    if let Some(exact) = input.get("exact_completion") {
        let route = exact_completion(
            exact["edge_hint"] == true,
            exact["facts_available"].as_bool().ok_or(INVALID)?,
            exact["command_available"].as_bool().ok_or(INVALID)?,
            exact["needs_lookup"].as_bool().ok_or(INVALID)?,
            exact["has_response"].as_bool().ok_or(INVALID)?,
        );
        return Ok(json!({"completion": route}));
    }
    let recording = input["recording"].as_bool().ok_or(INVALID)?;
    let workspace = input["workspace"].as_bool().ok_or(INVALID)?;
    Ok(json!({"worker_handoff": route(&input, recording, workspace)}))
}

/// Only a completed lookup can release the original edge. A positive block
/// hint requires a command even if the payload itself decoded correctly.
pub(crate) fn exact_completion(
    required: bool,
    facts: bool,
    command: bool,
    lookup: bool,
    response: bool,
) -> &'static str {
    if !facts {
        return "native_payload_facts_unavailable";
    }
    if required && !command {
        return "native_command_facts_unavailable";
    }
    match (lookup, response) {
        (true, _) => "lookup",
        (false, true) => "block",
        (false, false) => "continue",
    }
}

/// Compile the same route function for launchers that predate the handoff
/// stamp. A null sample represents anything outside a field's exact matches.
/// Drop tests that cannot change the result (e.g. a prior local denial).
pub(crate) fn project_routes(
    fields: &[(&str, Value)],
    edge: &mut Value,
    select: fn(&Value) -> &'static str,
) -> Value {
    let Some(((key, accepted), rest)) = fields.split_first() else {
        return json!(select(edge));
    };
    edge[*key] = accepted[0].clone();
    let yes = project_routes(rest, edge, select);
    edge[*key] = Value::Null;
    let no = project_routes(rest, edge, select);
    if yes == no {
        return yes;
    }
    json!([key, accepted, yes, no])
}

/// An integrity lookup is only requested after deriving a command. The
/// terminal reply cannot drop that command, even when the original edge
/// supplied no hint. Older renderers omit the completion stamp.
fn exact_delivery() -> Value {
    let terminal = [false, true].map(|required| {
        [false, true].map(|facts| {
            [false, true].map(|command| {
                [false, true]
                    .map(|response| exact_completion(required, facts, command, false, response))
            })
        })
    });
    json!({
        "terminal": terminal,
        "required": ([false, true].map(|hint| [hint, true])),
        "completed": ["block", "continue"],
        "missing": exact_completion(false, false, false, false, false),
        "fields": {"facts_available":"boolean", "command_available":"boolean",
                   "needs_lookup":false, "value":"object?"},
        "lookup": {"facts_available":true, "command_available":true, "needs_lookup":true},
        "optional": {"value":"null", "completion":[exact_completion(true, true, true, true, false)]},
        "accept": [[true, false], [true, true]],
        "command": [[false, false], [true, false]],
        "request": {"check":"command"},
        "kind": "exact_command_block"
    })
}

fn legacy_routes() -> Value {
    project_routes(
        &[
            ("local_cli_rule_blocked", json!([true])),
            ("recording_only_response", json!([true])),
            ("requires_approval", json!([true])),
            ("$recording", json!([true])),
            ("exact_command_block", json!([false])),
            ("$workspace", json!([true])),
            ("containment_route", json!(["sink"])),
            ("containment_rewrite", json!(["routed", "kept"])),
        ],
        &mut json!({}),
        |edge| route(edge, edge["$recording"] == true, edge["$workspace"] == true),
    )
}

/// Index by failure, then by response presence. Failure always wins.
fn handoffs(routes: &Value) -> Value {
    let mut plans = json!({});
    for (name, steps) in routes.as_object().expect("static handoff routes") {
        let first = &steps[0];
        plans[name] = match first.as_str() {
            Some("exact") => {
                json!({"call": first, "finish": [[steps[1], first], ["failed", "failed"]]})
            }
            Some("approval") => json!({"call": first, "finish": [["invalid", first]]}),
            _ => json!({"finish": [[first]]}),
        };
    }
    plans
}

/// Only an unchanged edge or the original rule can reuse recorded activity.
fn settlement() -> Value {
    json!({
        "custom_block": {"source": "rule", "recorded": true},
        "approval": {"source": "callback", "reviewed": true},
        "exact": {"source": "callback"},
        "rendered": {"source": "edge", "recorded": true},
        "outage": {"failure": "outage"},
        "failed": {"failure": "exact"},
        "invalid": {"failure": "invalid"}
    })
}

/// Compile the final delivery before packaging. The callback never chooses
/// its own precedence, activity credit, or the response to expose.
fn compile_delivery(plan: &mut Value) {
    let terminals = settlement();
    let mut outcomes = json!({});
    for (name, terminal) in terminals.as_object().expect("settlement table") {
        if let Some(failure) = terminal["failure"].as_str() {
            outcomes[name] = json!({"outage": plan["outages"][failure]});
            continue;
        }
        let source = terminal["source"].as_str().expect("response source");
        outcomes[name] = json!({
            "path": plan["response_paths"][source],
            "reviewed": terminal["reviewed"] == true,
            "recorded": [false, terminal["recorded"] == true]
        });
    }
    for handoff in plan["handoffs"]
        .as_object_mut()
        .expect("worker routes")
        .values_mut()
    {
        let finish = &handoff["finish"];
        let resolve = |failed: usize, returned: usize| {
            let key = finish[failed][returned].as_str().unwrap_or("invalid");
            outcomes[key].clone()
        };
        let row = |failed| [resolve(failed, 0), resolve(failed, 1)];
        handoff["delivery"] = json!([row(0), row(1)]);
    }
}

/// A worker can receive a route from either generation of the launcher.
/// Expand compound routes here so exact denials precede containment outages
/// in both cases. No helper can be started for an expired legacy answer.
pub(crate) fn delivery_plan() -> Value {
    let routes = json!({
        "custom_block": ["custom_block"],
        "approval": ["approval"],
        "exact": ["exact", "rendered"],
        "exact_then_outage": ["exact", "outage"],
        "outage": ["outage"],
        "rendered": ["rendered"]
    });
    let expired = project_routes(
        &[
            ("$recording", json!([true])),
            ("recording_only_response", json!([true])),
            ("local_cli_rule_blocked", json!([true])),
        ],
        &mut json!({}),
        |edge| {
            if edge["$recording"] == true
                && edge["recording_only_response"] == true
                && route(edge, true, false) == "rendered"
            {
                "rendered"
            } else {
                ""
            }
        },
    );
    let mut plan = json!({
        "legacy": legacy_routes(),
        "outages": {
            "invalid": {"reason_code": INVALID},
            "exact": {"reason": "HOL Guard could not identify this command safely."},
            "outage": {"reason_code": "native_containment_rewrite_unavailable"}
        },
        "completion": completion_transport(),
        "exact": exact_delivery(),
        "expired": expired,
        "queue": {
            // The store owns row identity and connector grouping. A one-time
            // review must never carry a reusable package key, even to a peer
            // that predates the current store-side check.
            "input": crate::hook_adapter_op::review_request::queue_input(),
            "live_wait_fields": crate::codex_live_wait_build::BRIDGE_FIELDS,
            "channels": std::collections::BTreeMap::from(CHANNELS),
            "default": ORDINARY,
            "notice_reserve_ms": NOTICE_RESERVE_MS,
            "max_notice_reserve_ms": MAX_NOTICE_RESERVE_MS
        },
        "settlement": settlement(),
        // A stored rule can carry a different note from the outer answer.
        // Pin the response path before any completion fields are applied.
        "response_paths": {
            "rule": ["edge", "local_cli_rule", "harness_response"],
            "edge": ["edge", "harness_response"],
            "callback": ["callback"]
        },
        "handoffs": handoffs(&routes),
        "routes": routes
    });
    compile_delivery(&mut plan);
    plan
}

pub(crate) fn route(edge: &Value, recording: bool, workspace: bool) -> &'static str {
    if edge["local_cli_rule_blocked"] == true {
        return "custom_block";
    }
    if edge["recording_only_response"] == true {
        return "rendered";
    }
    if edge["requires_approval"] == true {
        return "approval";
    }
    // An exact denial can still replace an otherwise unrenderable sink.
    let check = !recording && edge["exact_command_block"] != false;
    let outage = workspace
        && edge["containment_route"] == "sink"
        && !matches!(
            edge["containment_rewrite"].as_str(),
            Some("routed" | "kept")
        );
    match (check, outage) {
        (true, true) => "exact_then_outage",
        (true, false) => "exact",
        (false, true) => "outage",
        (false, false) => "rendered",
    }
}

#[cfg(test)]
#[path = "resident_hook_handoff_tests.rs"]
mod tests;
