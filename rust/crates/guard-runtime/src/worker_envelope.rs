//! Build the edge document without round-tripping the raw tool input.
//! Retain the client prefix order used by resident_hook_handoff::prepare.
use super::INVALID;
use serde_json::{json, Value};
use std::fmt::Write;

pub(super) fn build(input: &Value) -> Result<Value, String> {
    let on = |key: &str| input[key] == true;
    let transport = crate::resident_hook_edge_envelope::transport();
    let frame = &transport["frames"][usize::from(on("native_envelope"))];
    let mut header = format!(r#"{{"schema":{},"#, frame["schema"]);
    for key in frame["prefix"][usize::from(on("worker_handoff"))][usize::from(on("queue_delivery"))]
        .as_array()
        .ok_or(INVALID)?
    {
        write!(header, "{key}:true,").map_err(|_| INVALID)?;
    }
    let snapshot = &input["snapshot"];
    let harness = input["harness"].as_str().ok_or(INVALID)?;
    let mut source =
        json!({"cwd":input["cwd"],"home_dir":input["home_dir"],"guard_home":input["guard_home"]});
    let mut body = json!({
        "request_id":input["request_id"],"harness":harness,"event":input["event"],
        "deadline_budget_ms":input["deadline_budget_ms"],
        "policy_snapshot":{"generation":snapshot["generation"],"policy_digest":snapshot["policy_digest"],"runtime_identity":snapshot["runtime_identity"]}
    });
    if let Some(route) = input["source_route_harness"].as_str() {
        let external = &frame["external"][usize::from(on("source_route_supported"))];
        if let Some(hosts) = external.as_array() {
            let name = crate::native_review_link::canonical_harness(route);
            source["source_ref_external_allowed"] = json!(hosts.iter().any(|host| host == &name));
        } else {
            body["source_route_harness"] = json!(route);
        }
    } else {
        source["source_ref_external_allowed"] = json!(on("source_ref_external_allowed"));
    }
    if on("execution_context_supported") && !input["context"].is_null() {
        if !input["context"].is_object() {
            return Err(INVALID.into());
        }
        source["execution_environment"] = input["context"].clone();
    }
    body["source"] = source;
    for (name, key) in frame["snapshot"].as_object().ok_or(INVALID)? {
        body[name] = snapshot[key.as_str().ok_or(INVALID)?].clone();
    }
    for name in [
        "recording_only",
        "observe_local_cli",
        "record_pre_tool_activity",
        "record_activity",
        "post_tool_evidence_ack",
    ] {
        if on(name) {
            body[name] = json!(true);
        }
    }
    if on("record_receipt") {
        body.as_object_mut()
            .ok_or(INVALID)?
            .extend(frame["receipt"].as_object().ok_or(INVALID)?.clone());
    }
    if !input["local_cli_rules"].is_null() {
        let mut rules = input["local_cli_rules"].as_object().ok_or(INVALID)?.clone();
        if on("review_facts") {
            rules.extend(frame["review"].as_object().ok_or(INVALID)?.clone());
        }
        body["local_cli_rules"] = Value::Object(rules);
    }
    if !input["structured_output_config"].is_null() {
        body["structured_output_config"] = input["structured_output_config"].clone();
    }
    if !input["containment_sink"].is_null() {
        let mut sink = json!({"sink_command":input["containment_sink"]});
        if let Some(extra) = frame["sink"][harness].as_object() {
            sink.as_object_mut().ok_or(INVALID)?.extend(extra.clone());
        }
        body["containment_sink"] = sink;
    }
    for (key, value) in body.as_object().ok_or(INVALID)? {
        write!(header, "{}:{value},", json!(key)).map_err(|_| INVALID)?;
    }
    header.push_str(r#""raw_payload":"#);
    let suffix = "}";
    let size = input["payload_bytes"].as_u64().ok_or(INVALID)?;
    let available = guard_contracts::MAX_NATIVE_REQUEST_BYTES
        .checked_sub(header.len() + suffix.len())
        .ok_or(INVALID)?;
    if size > available as u64 {
        return Err(INVALID.into());
    }
    Ok(json!({"prefix":header,"suffix":suffix,"bytes":size}))
}
