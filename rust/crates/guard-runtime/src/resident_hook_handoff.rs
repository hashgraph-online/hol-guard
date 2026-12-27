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
        "feature": COMPLETION_FEATURE, "command": COMMAND, "timeout_ms": 1000,
        "queued_review": {
            "source":"connector_setup", "input":SETUP_REASON, "stamp":QUEUED_FIELDS,
            "output":REASON, "type":"string"
        },
        "transition": {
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

/// A worker can receive a route from either generation of the launcher.
/// Expand compound routes here so exact denials precede containment outages
/// in both cases. No helper can be started for an expired legacy answer.
pub(crate) fn delivery_plan() -> Value {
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
    json!({
        "legacy": legacy_routes(),
        "completion": completion_transport(),
        "exact": exact_delivery(),
        "expired": expired,
        "queue": {
            "channels": std::collections::BTreeMap::from(CHANNELS),
            "default": ORDINARY,
            "notice_reserve_ms": NOTICE_RESERVE_MS,
            "max_notice_reserve_ms": 60_000
        },
        "routes": {
            "custom_block": ["custom_block"],
            "approval": ["approval"],
            "exact": ["exact", "rendered"],
            "exact_then_outage": ["exact", "outage"],
            "outage": ["outage"],
            "rendered": ["rendered"]
        }
    })
}

fn route(edge: &Value, recording: bool, workspace: bool) -> &'static str {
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
mod tests {
    use super::*;

    #[test]
    fn exact_lookup_cannot_drop_its_command_or_repeat() {
        let plan = exact_delivery();
        assert_eq!(plan["required"][0][1], true);
        assert_eq!(
            plan["terminal"][1][1][0][0],
            "native_command_facts_unavailable"
        );
        assert_eq!(plan["terminal"][0][1][0][0], "continue");
        assert_eq!(plan["terminal"][1][1][1][1], "block");
        assert_eq!(plan["fields"]["needs_lookup"], false);
        assert_eq!(plan["optional"]["completion"], json!(["lookup"]));
    }

    #[test]
    fn legacy_expiry_keeps_only_the_completed_watch_route() {
        let plan = delivery_plan();
        assert_eq!(
            plan["expired"],
            json!([
                "$recording",
                [true],
                [
                    "recording_only_response",
                    [true],
                    ["local_cli_rule_blocked", [true], "", "rendered"],
                    ""
                ],
                ""
            ])
        );
        let sink = json!({"containment_route": "sink"});
        let check = route(&sink, false, true);
        assert_eq!(plan["routes"][check], json!(["exact", "outage"]));
        let denied = json!({"containment_route": "sink", "local_cli_rule_blocked": true});
        assert_eq!(
            plan["routes"][route(&denied, false, true)],
            json!(["custom_block"])
        );
    }

    #[test]
    fn legacy_counters_share_resident_epoch_and_regression_rules() {
        let before = json!({"epoch":"a","totals":{"pages":1,"records":2,"failures":1}});
        let mut after = json!({"epoch":"a","totals":{"pages":2,"records":5,"failures":1}});
        let project = |current: &Value| {
            legacy(
                json!({"evidence_cursor":{"previous":before,"current":current}})
                    .to_string()
                    .as_bytes(),
            )
        };
        assert_eq!(
            project(&after).unwrap(),
            json!({
                "cursor":after,"quiesced":null,"delta":{"pages":1,"records":3,"failures":0}
            })
        );
        assert_eq!(project(&before).unwrap()["delta"]["records"], 0);
        after["totals"]["failures"] = json!(0);
        assert!(project(&after).is_err());
        after["epoch"] = json!("b");
        assert_eq!(project(&after).unwrap()["delta"], after["totals"]);
        for bad in [json!(-1), json!(true), Value::Null, json!(1e30)] {
            after["totals"]["records"] = bad;
            assert!(project(&after).is_err());
        }
        assert!(legacy(br#"{"evidence_cursor":{},"queue_harness":"test"}"#).is_err());
    }

    #[test]
    fn queue_delivery_is_opt_in_and_bound_to_the_answering_harness() {
        let body = br#""harness":"caller","raw_payload":{"queue_delivery":true}}"#;
        let client = prepare(&[PREFIX, MARKER, QUEUE_MARKER, body].concat())
            .unwrap()
            .unwrap();
        assert_eq!(client.payload, [PREFIX, body].concat());
        let old = prepare(&[PREFIX, MARKER, body].concat()).unwrap().unwrap();
        for (harness, channel) in [
            (" Claude_Code ", "notice"),
            ("CODEX", "live_wait"),
            ("pi", "ordinary"),
        ] {
            let reply = json!({"schema":"guard-hook-edge-result.v2","event_name":"PreToolUse",
                "requires_approval":true, "harness":harness})
            .to_string()
            .into_bytes();
            let current =
                crate::strict_json_value(&client.project(reply.clone()).unwrap()).unwrap();
            let previous = crate::strict_json_value(&old.project(reply).unwrap()).unwrap();
            assert!(previous.get("queue_delivery").is_none());
            let helper = legacy(json!({"queue_harness":harness}).to_string().as_bytes()).unwrap();
            assert_eq!(current["queue_delivery"], helper);
            assert_eq!(helper["channel"], channel);
            assert_eq!(helper["harness"], harness);
        }
        assert!(legacy(br#"{"queue_harness":"pi","channel":"live_wait"}"#).is_err());
    }

    #[test]
    fn completion_fields_cannot_replace_the_decision_or_approval_link() {
        let fields = |stamp: Value| {
            let bytes = serde_json::to_vec(&json!({"completion_fields": stamp})).unwrap();
            legacy(&bytes).map(|answer| answer["fields"].clone())
        };
        assert_eq!(
            fields(
                json!({"kind":"queued_review","setup_reason":"Set up the tool.",
                "approval_url":"ignored","decision":"allow"})
            )
            .unwrap(),
            json!({"reason":"Set up the tool."})
        );
        assert_eq!(
            fields(json!({"kind":"queued_review","setup_reason":false})).unwrap(),
            json!({})
        );
        assert_eq!(
            fields(json!({"kind":"transition","transition":{
                "observation":{"request_id":"request"},"decision":"allow"}}))
            .unwrap(),
            json!({"guard_transition_observation":{"request_id":"request"}})
        );
        assert_eq!(
            fields(json!({"kind":"transition","transition":{"observation":null}})).unwrap(),
            json!({})
        );
        assert!(fields(json!({"kind":"unknown"})).is_err());
    }

    #[test]
    fn handoff_preserves_legacy_bytes_and_binds_the_workspace() {
        let body = br#""source":{"cwd":"/work"},"raw_payload":{"worker_handoff":true}}"#;
        let original = [PREFIX, body].concat();
        assert!(prepare(&original).unwrap().is_none());
        let plan = prepare(&[PREFIX, MARKER, body].concat()).unwrap().unwrap();
        assert_eq!(plan.payload, original);
        let reply = br#"{"schema":"guard-hook-edge-result.v2","event_name":"PreToolUse","containment_route":"sink"}"#;
        let answer = plan.project(reply.to_vec()).unwrap();
        let projected = crate::strict_json_value(&answer).unwrap();
        assert_eq!(projected["worker_handoff"], "exact_then_outage");
        assert!(plan.project(answer).is_err());
        let refusal = br#"{"error":"native_policy_snapshot_not_current"}"#;
        assert_eq!(plan.project(refusal.to_vec()).unwrap(), refusal);
    }

    #[test]
    fn custom_and_watch_precede_approval_and_exact_review() {
        let mut edge = json!({"local_cli_rule_blocked":true, "recording_only_response":true,
            "requires_approval":true,"containment_route":"sink","exact_command_block":true});
        assert_eq!(route(&edge, false, true), "custom_block");
        edge["local_cli_rule_blocked"] = json!(false);
        assert_eq!(route(&edge, false, true), "rendered");
        edge["recording_only_response"] = json!(false);
        assert_eq!(route(&edge, false, true), "approval");
        edge["requires_approval"] = json!(false);
        assert_eq!(route(&edge, true, true), "outage");
        assert_eq!(route(&edge, false, false), "exact");
        edge["containment_rewrite"] = json!("kept");
        assert_eq!(route(&edge, false, true), "exact");
        edge["exact_command_block"] = json!(false);
        assert_eq!(route(&edge, false, true), "rendered");
        edge["workspace"] = json!(true);
        edge["recording"] = json!(false);
        assert_eq!(
            legacy(&serde_json::to_vec(&edge).unwrap()).unwrap()["worker_handoff"],
            "rendered"
        );
    }
}
