//! Admit edge channels against the selected resident before collecting host facts.
use super::INVALID;
use serde_json::{json, Value};

pub(super) fn admit(facts: &Value) -> Result<Value, String> {
    let plan = crate::resident_hook_edge_envelope::transport();
    let features = facts["features"].as_array().ok_or(INVALID)?;
    let offered = |requirement: &Value| match requirement.as_array() {
        Some(all) => all.iter().all(|item| features.contains(item)),
        None => requirement.is_string() && features.contains(requirement),
    };
    let harness = facts["harness"].as_str().ok_or(INVALID)?;
    let event = crate::hook_payload_facts_op::event_from_fields(|key| {
        if key == "event" {
            facts["event"].as_str()
        } else {
            None
        }
    });
    let profile = &plan["events"][&event];
    if !offered(&plan["required"]) || profile.get("requires").is_some_and(|needs| !offered(needs)) {
        return Err(INVALID.into());
    }
    let supports = |key: &str| offered(&plan["optional"][key]);
    let structured = crate::hook_direct::pi::structured_mediation(harness, &event);
    let available = |key: &str| match key {
        "structured" => structured,
        "unstructured" => !structured,
        "configured" | "local" | "digest" | "containment" => facts[key] == true,
        "tool" => profile["tool"] == true,
        _ => supports(key),
    };
    let channel = |name: &str| {
        plan["channels"][name].as_array().is_some_and(|needs| {
            needs
                .iter()
                .all(|need| need.as_str().is_some_and(available))
        })
    };
    for name in ["rules", "review", "view", "binding"] {
        if channel(name) && !offered(&plan[name]) {
            return Err(INVALID.into());
        }
    }
    let generation = facts["generation"].as_u64().ok_or(INVALID)?;
    if generation == 0 {
        return Err(INVALID.into());
    }
    let mut id = facts["request_id"].clone();
    if !id.is_null() {
        let value = id.as_str().ok_or(INVALID)?;
        if value.len() > 256
            || !value.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.:-".contains(&b))
        {
            return Err(INVALID.into());
        }
    }
    let probe = &facts["probe"];
    let mut expected = Value::Null;
    if probe["schema"] == plan["probe"]["schema"] {
        let name = probe["request_id"].as_str().ok_or(INVALID)?;
        if !crate::transition_hook_observation::request_id(name) {
            return Err(INVALID.into());
        }
        expected = json!(name);
    } else if id.is_null() && supports("request_id") {
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| INVALID)?;
        id = json!(hex::encode(nonce));
    }
    if !id.is_null() {
        expected = id.clone();
    }
    let activity = facts["activity"] == true && supports("activity");
    let ack = facts["evidence"] == true
        && supports("envelope")
        && (activity || facts["receipt"] == true)
        && features
            .iter()
            .any(|v| v == crate::edge_receipt::POST_TOOL_EVIDENCE_ACK_FEATURE);
    Ok(json!({
        "event":event,"expected":expected,"rules":channel("rules"),"sink":channel("sink"),
        "options":{
            "request_id":id,"execution_context_supported":supports("context"),
            "source_route_supported":supports("source"),"native_envelope":supports("envelope"),
            "worker_handoff":channel("handoff"),"queue_delivery":channel("queue"),
            "review_facts":channel("review"),"record_activity":activity,
            "record_pre_tool_activity":facts["pre_activity"]==true&&supports("pre_activity"),
            "post_tool_evidence_ack":ack
        }
    }))
}
