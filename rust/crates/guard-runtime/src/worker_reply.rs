//! Validate current and legacy responses before acknowledging any evidence.
use crate::{hook_payload_facts_op, resident_hook_edge_envelope, resident_hook_handoff};
use serde_json::{json, Value};

fn field(value: &Value, spec: &Value) -> bool {
    match spec {
        Value::Object(_) => variant(value, spec, &Value::Null, &Value::Null, false),
        Value::Bool(_) => value == spec,
        Value::Array(items) => items.contains(value),
        _ => match spec.as_str() {
            Some("string") => value.is_string(),
            Some("string?") => value.is_string() || value.is_null(),
            Some("nonempty") => value.as_str().is_some_and(|v| !v.is_empty()),
            Some("null") => value.is_null(),
            Some("object") => value.is_object(),
            Some("boolean") => value.is_boolean(),
            _ => false,
        },
    }
}

pub(super) fn direct(edge: &Value, input: &Value, plan: &Value) -> bool {
    let Some(mut facts) = input["routing"].as_object().cloned() else {
        return false;
    };
    let Some(harness) = input["harness"].as_str() else {
        return false;
    };
    let event = hook_payload_facts_op::runtime_event(&facts);
    if edge.as_object().map(|obj| obj.len()) != Some(1) {
        return edge["event_name"] == event
            && edge["harness"] == harness
            && valid(
                edge,
                &Value::Null,
                &resident_hook_edge_envelope::transport(),
            );
    }
    if !edge["harness_response"].is_object() {
        return false;
    }
    let Some(routes) = plan["compact"].get(&event) else {
        return true;
    };
    if let Some(tool) = facts.get("tool_name").and_then(Value::as_str) {
        let name = crate::claude_hook_bridge_render::py_strip(tool).to_lowercase();
        facts.insert("tool_name".into(), json!(name));
    }
    route(&routes[harness], &Value::Object(facts)) == Some("compact")
}

fn variant(
    value: &Value,
    required: &Value,
    optional: &Value,
    nullable: &Value,
    open: bool,
) -> bool {
    let (Some(map), Some(keys)) = (value.as_object(), required.as_object()) else {
        return false;
    };
    keys.keys().all(|key| map.contains_key(key))
        && map.iter().all(|(key, v)| {
            if let Some(spec) = keys.get(key) {
                field(v, spec)
            } else if let Some(spec) = optional.get(key) {
                (v.is_null()
                    && nullable.as_array().is_some_and(|names| {
                        names.iter().any(|n| n.as_str() == Some(key.as_str()))
                    }))
                    || field(v, spec)
            } else {
                open
            }
        })
}

fn evidence(value: &Value) -> bool {
    let facts = hook_payload_facts_op::transport();
    let optional = json!({"payload_facts":facts["review"]});
    facts["evidence"].as_array().is_some_and(|forms| {
        forms
            .iter()
            .any(|form| variant(value, form, &optional, &Value::Null, false))
    })
}

/// Resolve all review inputs from a single validated edge reply before any
/// store operation. The command lookup carries the binding on the same pipe.
pub(super) fn review(facts: &Value) -> Option<(Value, Value)> {
    let inputs = &facts["inputs"];
    let row = &inputs["evidence"];
    let payload = &row["payload_facts"];
    if !evidence(row) || row["policy_binding_valid"] != true || !payload.is_object() {
        return None;
    }
    let mut selection = facts.clone();
    // Freeze the cutoff before the first lookup. A later callback can
    // report expiry, but cannot extend the original spend window.
    let clock = facts.get("clock")?;
    let claim = facts["claim"].as_bool()?;
    let claimed = facts["claimed"].as_bool()?;
    let mut cutoff = None;
    let mut expired = false;
    if !clock.is_null() {
        let remaining = clock["remaining"].as_f64()?;
        expired = remaining <= 0.0;
        if claim && (claimed || !expired) {
            let millis = (clock["wall"].as_f64()? + remaining) * 1000.0;
            if !millis.is_finite() || millis < i64::MIN as f64 || millis >= i64::MAX as f64 {
                return None;
            }
            cutoff = Some(millis as i64);
        }
    }
    selection["expired"] = json!(expired);
    selection["spend_before_ms"] = json!(cutoff);
    let bound = row["binding"].is_string();
    selection["bound"] = json!(bound);
    selection["effect"] = json!(bound && facts["effect"] == true);
    selection["inputs"] = json!({
        "custom_response": inputs["custom_response"].as_bool()?,
        "saved_decision": inputs["saved_decision"].as_bool()?,
        "containment_receipt_only": payload["receipt_only"],
        "package_response": !payload["package_review_reason"].is_null(),
    });
    let binding = json!({
        "identity": row["binding"], "token": row["token"],
        "once_only_reason": row["once_only_reason"],
        "tool_name": payload["tool_name"], "artifact_id": payload["artifact_id"],
        "launch_target": payload["launch_target"],
        "command": if payload["is_command"] == true { &payload["launch_target"] } else { &Value::Null },
        "connector_candidate": payload["connector_candidate"],
        "package_review_reason": payload["package_review_reason"],
        "spend_before_ms": selection["spend_before_ms"]
    });
    Some((selection, binding))
}

pub(super) fn route<'a>(mut tree: &'a Value, fields: &Value) -> Option<&'a str> {
    while let Some(node) = tree.as_array() {
        let key = node.first()?.as_str()?;
        let yes = node.get(1)?.as_array()?.contains(&fields[key]);
        tree = node.get(if yes { 2 } else { 3 })?;
    }
    tree.as_str()
}

fn valid(edge: &Value, options: &Value, plan: &Value) -> bool {
    let spec = &plan["reply"];
    let Some(harness) = edge["harness"].as_str() else {
        return false;
    };
    let mut optional = spec["optional"].clone();
    if options["worker_handoff"] == true && edge["event_name"] == "PreToolUse" {
        let Some(name) = edge["worker_handoff"].as_str() else {
            return false;
        };
        let delivery = resident_hook_handoff::delivery_plan();
        let Some(action) = delivery["handoffs"].get(name) else {
            return false;
        };
        optional["worker_handoff"] = json!("string");
        if options["queue_delivery"] == true && action["call"] == "approval" {
            optional["queue_delivery"] = json!("object");
        }
    }
    variant(edge, &spec["required"], &optional, &spec["nullable"], false)
        && !harness.is_empty()
        && harness.chars().count() as u64 <= spec["max_harness"].as_u64().unwrap_or(0)
        && edge["receipt"]["request_id"].is_string()
        && route(&spec["stamps"], edge) == Some("accept")
        && (variant(edge, &json!({}), &spec["no_rule"], &Value::Null, true)
            || spec["rules"].as_array().is_some_and(|rules| {
                rules
                    .iter()
                    .any(|rule| variant(edge, rule, &Value::Null, &Value::Null, true))
            }))
        && (edge["review_evidence"].is_null() || evidence(&edge["review_evidence"]))
}

fn bound(edge: &Value, input: &Value, plan: &Value) -> bool {
    let admitted = &input["admitted"];
    let Some(harness) = input["harness"].as_str() else {
        return false;
    };
    let Some(actual) = edge["harness"].as_str() else {
        return false;
    };
    let aliases = &plan["aliases"];
    let canonical = crate::native_review_link::canonical_harness(harness);
    let expected = &admitted["expected"];
    edge["event_name"] == admitted["event"]
        && aliases[actual].as_str().unwrap_or(actual)
            == aliases[&canonical].as_str().unwrap_or(&canonical)
        && (expected.is_null()
            || (&edge["request_id"] == expected && &edge["receipt"]["request_id"] == expected))
}

pub(super) fn inspect(input: &Value) -> Value {
    if let Some(row) = input.get("review_evidence") {
        return json!({"valid_evidence":evidence(row)});
    }
    let edge = &input["edge"];
    let plan = resident_hook_edge_envelope::transport();
    let admitted = &input["admitted"];
    let options = &admitted["options"];
    if input["error"] == "native_hook_event_unsupported" {
        return json!({"unsupported":true});
    }
    if valid(edge, options, &plan) && bound(edge, input, &plan) {
        return json!({"accepted":true});
    }
    let missing = input["missing"] == true;
    let phase = if missing {
        "before_send"
    } else {
        "before_write"
    };
    let attempt = crate::hook_direct_evidence::delivery_plan();
    let certain = attempt["attempt"][phase]
        .as_array()
        .is_some_and(|list| list.contains(&input["error"]));
    json!({"failure":if missing{"native_hook_edge_unavailable"}else{super::INVALID},
 "uncertain":options["post_tool_evidence_ack"]==true&&!certain})
}
