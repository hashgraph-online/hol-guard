//! Materialize a daemon hook request into the resident's admitted edge envelope.

use guard_command::pretool::generic::call_directory::{
    names_call_directory, remove_call_directory,
};
use guard_command::pretool::git_session_directory::COMMAND_DIRECTORY_FIELD;
use guard_contracts::{GUARD_HOOK_ENVELOPE_V2_SCHEMA, MAX_NATIVE_REQUEST_BYTES};
use serde_json::{json, Value};

pub(crate) const FEATURE: &str = "native-hook-edge-envelope-v1";
pub(crate) const SOURCE_ROUTE_FEATURE: &str = "native-hook-edge-source-route-v1";
pub(crate) const CLIENT_SCHEMA: &str = "guard-hook-edge-client.v1";
pub(crate) const BASH_FEATURE: &str = "native-bound-bash-envelope-v1";
pub(crate) const BASH_COMMAND: &str = "bound-bash-envelope";

const RECEIPT_ACTIVITY: [&str; 2] = ["record_activity", "record_pre_tool_activity"];
const NATIVE_SINK_HARNESS: &str = "cursor";

/// An earlier client needs the materialized fields on the wire. A current
/// client derives them itself and rejects caller-supplied sink and rule stamps.
fn frames() -> Value {
    let external = crate::hook_direct::pi::PI_HARNESSES;
    let mut receipt = json!({"record_receipt": true});
    for key in RECEIPT_ACTIVITY {
        receipt[key] = json!(true);
    }
    json!([
        {
            "schema": GUARD_HOOK_ENVELOPE_V2_SCHEMA,
            "snapshot": {"policy_generation": "generation"},
            "receipt": receipt,
            "sink": {(NATIVE_SINK_HARNESS): {"native_sink": true}},
            "review": {"review_payload_facts": true},
            "external": [external, external],
            "prefix": [[[], []], [[], []]]
        },
        {
            "schema": CLIENT_SCHEMA,
            "snapshot": {},
            "receipt": {"record_receipt": true},
            "sink": {},
            "review": {},
            "external": [external, null],
            "prefix": [[[], []], [["worker_handoff"], ["worker_handoff", "queue_delivery"]]]
        }
    ])
}

/// Admission requirements for clients negotiating an earlier resident.
pub(crate) fn transport() -> Value {
    let context = "git-execution-context-v1";
    let authority = "pre-tool-generic-authority-v1";
    json!({
        "aliases": crate::edge::HARNESS_ALIASES.iter().copied().collect::<std::collections::BTreeMap<_,_>>(),
        "probe": crate::transition_hook_observation::probe_transport(),
        "default_ms": 750,
        "max_ms": 9000,
        "reply": reply_contract(),
        "required": ["hook-envelope-v2", "native-resident-client-v1",
                     "hook-harness-response-v1", "edge-self-check-v1"],
        "events": {
            "PreToolUse": {"requires": [authority, context], "tool": true},
            "UserPromptSubmit": {"requires": [authority]},
            "PostToolUse": {"requires": []}
        },
        "rules": [guard_contracts::EDGE_LOCAL_CLI_RULE_FEATURE,
                  guard_contracts::EDGE_LOCAL_CLI_RULE_STAMP_FEATURE],
        "review": [guard_contracts::EDGE_REVIEW_EVIDENCE_FEATURE,
                   guard_contracts::EDGE_REVIEW_PAYLOAD_FACTS_FEATURE],
        "rule_seconds": 5,
        "binding": crate::edge_structured::DIRECT_LANE_FEATURE,
        "view": "edge-structured-output-v1",
        "channels": {
            "binding": ["structured"],
            "view": ["unstructured", "configured"],
            "rules": ["tool", "local"],
            "review": ["tool", "local", "digest"],
            "sink": ["tool", "containment"],
            "handoff": ["tool", "containment", "envelope", "handoff"],
            "queue": ["tool", "containment", "envelope", "handoff", "queue"]
        },
        "frames": frames(),
        "optional": {
            "envelope": FEATURE,
            "source": SOURCE_ROUTE_FEATURE,
            "request_id": crate::edge::REQUEST_BINDING_FEATURE,
            "context": context,
            "activity": crate::edge_receipt::EDGE_ACTIVITY_RECORD_FEATURE,
            "pre_activity": crate::edge_receipt::EDGE_PRE_TOOL_ACTIVITY_RECORD_FEATURE,
            "handoff": crate::resident_hook_handoff::FEATURE,
            "queue": crate::resident_hook_handoff::QUEUE_FEATURE
        }
    })
}

/// Validate legacy and current frames before transporting their stamps.
/// The retired grant route may still arrive from an older peer.
fn reply_contract() -> Value {
    use guard_contracts::GuardHookPayloadKindV2::{EncryptedPayloadRef, Inline, SourceFileRef};
    let stamps = crate::resident_hook_handoff::project_routes(
        &[
            ("post_tool_discovery_recorded", json!([true])),
            ("event_name", json!(["PostToolUse"])),
            ("containment_rewrite", json!(["routed", "kept"])),
            ("containment_route", json!(["sink"])),
        ],
        &mut json!({}),
        |reply| {
            if (reply["post_tool_discovery_recorded"] == true
                && reply["event_name"] != "PostToolUse")
                || (!reply["containment_rewrite"].is_null() && reply["containment_route"] != "sink")
            {
                "reject"
            } else {
                "accept"
            }
        },
    );
    json!({
        "required": {
            "schema": [guard_contracts::GUARD_HOOK_EDGE_RESULT_V2_SCHEMA],
            "authority": ["rust"],
            "harness": "string",
            "event_name": ["PreToolUse", "UserPromptSubmit", "PostToolUse"],
            "payload_kind": [Inline, SourceFileRef, EncryptedPayloadRef],
            "result": "object",
            "receipt": "object",
            "harness_response": "object",
            "requires_approval": "boolean",
            "recording_only_response": "boolean",
            "containment_route": ["none", "sink", "grant"]
        },
        "optional": {
            "request_id": "string",
            "local_cli_rule_blocked": "boolean",
            "containment_rewrite": ["routed", "kept"],
            "local_cli_rule": "object",
            "review_evidence": "object",
            "receipt_recorded": "boolean",
            "activity_recorded": "boolean",
            "post_tool_discovery_recorded": "boolean",
            "transition_hook_observation": "object",
            "exact_command_block": "boolean"
        },
        "nullable": ["local_cli_rule_blocked", "containment_rewrite", "local_cli_rule",
                     "review_evidence", "transition_hook_observation"],
        "stamps": stamps,
        "rules": ([false, true].map(|blocked| json!({
            "local_cli_rule": {"blocked": blocked, "harness_response": "object"},
            "local_cli_rule_blocked": blocked
        }))),
        "no_rule": {"local_cli_rule": "null", "local_cli_rule_blocked": "null"},
        "max_harness": 64
    })
}

/// The sink has already applied the tool cwd. Keep the review and execution
/// payloads identical, using only the environment observed at the sink.
pub(crate) fn bash_envelope(input: &[u8]) -> Result<Value, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        request_id: String,
        harness: String,
        cwd: String,
        home_dir: String,
        guard_home: String,
        execution_environment: Value,
        snapshot: Value,
        payload: Value,
    }
    let invalid = || "native_bash_envelope_unavailable".to_owned();
    let mut request: Request = serde_json::from_slice(input).map_err(|_| invalid())?;
    let moved = names_call_directory(&request.payload);
    let payload = request.payload.as_object_mut().ok_or_else(invalid)?;
    if !matches!(request.harness.as_str(), "pi" | "omp")
        || request.request_id.is_empty()
        || payload.get("hook_event_name").and_then(Value::as_str) != Some("PreToolUse")
        || payload.get("tool_name").and_then(Value::as_str) != Some("bash")
        || !request.execution_environment.is_object()
    {
        return Err(invalid());
    }
    let tool = payload
        .get("tool_input")
        .and_then(Value::as_object)
        .ok_or_else(invalid)?;
    if tool
        .get("command")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(invalid());
    }
    remove_call_directory(payload);
    payload.remove("guard_execution_environment");
    payload.insert("cwd".into(), json!(request.cwd));
    if moved {
        // The folder below is the tool's, so the session's own is unknown.
        payload.insert(COMMAND_DIRECTORY_FIELD.into(), json!(true));
    }
    let mut wire = json!({
        "schema": CLIENT_SCHEMA,
        "request_id": request.request_id,
        "harness": request.harness,
        "event": "PreToolUse",
        "raw_payload": payload,
        "deadline_budget_ms": 5000,
        "policy_snapshot": {
            "generation": request.snapshot["generation"],
            "policy_digest": request.snapshot["policy_digest"],
            "runtime_identity": request.snapshot["runtime_identity"],
        },
        "source": {
            "cwd": request.cwd,
            "home_dir": request.home_dir,
            "guard_home": request.guard_home,
            "execution_environment": request.execution_environment,
            "source_ref_external_allowed": false,
        },
    });
    materialize(&mut wire)?;
    Ok(wire)
}

pub(crate) fn is_hook_envelope(schema: Option<&str>) -> bool {
    matches!(schema, Some(GUARD_HOOK_ENVELOPE_V2_SCHEMA | CLIENT_SCHEMA))
}

pub(crate) fn materialize(value: &mut Value) -> Result<bool, String> {
    if value.get("schema").and_then(Value::as_str) != Some(CLIENT_SCHEMA) {
        return Ok(false);
    }
    let invalid = || "native_request_schema_unsupported".to_owned();
    let wire = value.as_object_mut().ok_or_else(invalid)?;
    if ["operation", "policy_generation"]
        .iter()
        .any(|key| wire.contains_key(*key))
    {
        return Err(invalid());
    }
    let generation = wire
        .get("policy_snapshot")
        .and_then(|snapshot| snapshot.get("generation"))
        .and_then(Value::as_u64)
        .filter(|generation| *generation > 0)
        .ok_or_else(invalid)?;
    wire.insert("schema".to_owned(), json!(GUARD_HOOK_ENVELOPE_V2_SCHEMA));
    wire.insert("policy_generation".to_owned(), json!(generation));

    if let Some(route) = wire.remove("source_route_harness") {
        let harness = route.as_str().ok_or_else(invalid)?;
        let source = wire
            .get_mut("source")
            .and_then(Value::as_object_mut)
            .ok_or_else(invalid)?;
        if source.contains_key("source_ref_external_allowed") {
            return Err(invalid());
        }
        source.insert(
            "source_ref_external_allowed".to_owned(),
            json!(crate::hook_direct::pi::source_ref_external_allowed(harness)),
        );
    }

    if wire.get("record_receipt") == Some(&Value::Bool(true)) {
        for field in RECEIPT_ACTIVITY {
            if wire.get(field).is_some_and(|flag| !flag.is_boolean()) {
                return Err(invalid());
            }
            wire.insert(field.to_owned(), Value::Bool(true));
        }
    }

    let cursor = wire.get("harness").and_then(Value::as_str) == Some(NATIVE_SINK_HARNESS);
    if let Some(sink) = wire
        .get_mut("containment_sink")
        .and_then(Value::as_object_mut)
    {
        if sink.contains_key("native_sink") {
            return Err(invalid());
        }
        if cursor {
            sink.insert("native_sink".to_owned(), Value::Bool(true));
        }
    }
    if let Some(rules) = wire
        .get_mut("local_cli_rules")
        .and_then(Value::as_object_mut)
    {
        if rules.contains_key("review_payload_facts") {
            return Err(invalid());
        }
        if rules
            .get("exact_action_control_digest")
            .is_some_and(|digest| !digest.is_null())
        {
            rules.insert("review_payload_facts".to_owned(), Value::Bool(true));
        }
    }
    Ok(true)
}

pub(crate) fn for_foreign_peer(value: &mut Value) -> Result<Option<Vec<u8>>, String> {
    if !materialize(value)? {
        return Ok(None);
    }
    if let Some(wire) = value.as_object_mut() {
        if wire.remove("post_tool_evidence_ack") == Some(Value::Bool(true)) {
            // An older resident cannot acknowledge discovery independently.
            // Keep this review read-only so its caller can hand off all evidence once.
            for field in [
                "record_receipt",
                "record_activity",
                "record_pre_tool_activity",
            ] {
                wire.remove(field);
            }
        }
    }
    let bytes = serde_json::to_vec(value).map_err(|_| "native_request_schema_unsupported")?;
    if bytes.len() > MAX_NATIVE_REQUEST_BYTES {
        return Err("native_client_stream_request_too_large".to_owned());
    }
    Ok(Some(bytes))
}

#[cfg(test)]
#[path = "resident_hook_edge_envelope_tests.rs"]
mod tests;
