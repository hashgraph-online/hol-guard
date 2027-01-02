//! Passive policy status: render locally validated facts and one Cloud answer.

use serde_json::{json, Value};

use crate::runner_authority_detector::args_object;
use crate::runner_authority_op::KindResult;

pub(crate) const FEATURE: &str = "policy-delivery-status-v1";
const STATES: [&str; 3] = ["applied", "pending", "rejected"];
const MAX_DEVICES: usize = 500;

pub(crate) fn dispatch(args: &Value) -> KindResult {
    args_object(args)?;
    let mut payload = project_local(&args["local"]);
    payload["delivery"] = project_delivery(&args["delivery"]);
    let text = render(&payload);
    Ok(json!({"payload":payload,"text":text}))
}

fn caption(value: &Value, limit: usize) -> Option<String> {
    let raw = value.as_str()?;
    // A long field may already have been framed to its exact visible prefix
    // by the transport, with one trailing sentinel to preserve interior space.
    let raw = guard_contracts::python_strip(raw);
    (!raw.is_empty()).then(|| raw.chars().take(limit).collect())
}

fn integer(value: &Value) -> Option<String> {
    let text = value.as_number()?.to_string();
    text.trim_start_matches('-')
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then_some(text)
}

fn count(value: &Value) -> Option<Value> {
    integer(value)
        .filter(|number| !number.starts_with('-'))
        .map(|_| value.clone())
}

fn version(value: &Value) -> Option<String> {
    integer(value).or_else(|| caption(value, 200))
}

fn project_local(facts: &Value) -> Value {
    let bundle = &facts["bundle"];
    let ack = &facts["ack"];
    let stored = &facts["stored_error"];
    let stored_reason = caption(&stored["reason"], 200);
    let reason = facts["rejection"]
        .as_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| stored_reason.clone());
    let stored_shown = reason.is_some() && reason == stored_reason;
    let live_version = version(&bundle["bundleVersion"]);
    let ack_version = version(&ack["bundleVersion"]);
    json!({
        "local": facts["document"],
        "live": {
            "version": live_version,
            "numbered": integer(&bundle["bundleVersion"]).is_some(),
            "bundleHash": caption(&bundle["bundleHash"],200),
            "mode": caption(&facts["mode"],200),
            "rolloutState": caption(&bundle["rolloutState"],200),
            "enforced": facts["enforced"].as_bool().unwrap_or(false)
        },
        "lastSync": caption(&facts["last_sync"],200),
        "lastAck": {
            "status": caption(&ack["status"],200),
            "appliedAt": caption(&ack["appliedAt"],200).or_else(|| caption(&ack["observedAt"],200)),
            "version": ack_version,
            "currentVersion": live_version.is_some() && live_version == ack_version
        },
        "rejectionReason": reason,
        "rejectionRuleId": stored_shown.then(|| caption(&stored["ruleId"],128)).flatten(),
        "rejectionMessage": stored_shown.then(|| caption(&stored["message"],512)).flatten(),
    })
}

fn state_counts(value: &Value) -> Option<Value> {
    Some(json!({
        "applied":count(&value["applied"])?,
        "pending":count(&value["pending"])?,
        "rejected":count(&value["rejected"])?,
    }))
}

fn project_delivery(facts: &Value) -> Value {
    let Some(response) = facts["response"].as_object() else {
        return json!({"available":false,"reason":facts["reason"]});
    };
    let devices: Vec<Value> = response
        .get("devices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(MAX_DEVICES)
        .filter(|row| row.is_object())
        .map(|row| {
            let state = caption(&row["state"], 32).filter(|state| STATES.contains(&state.as_str()));
            json!({"id":caption(&row["id"], 128),"name":caption(&row["name"],128),
                "state":state.as_deref().unwrap_or("pending"),"reason":caption(&row["reason"],200)})
        })
        .collect();
    // The old report compares projected IDs to the raw local installation ID.
    let mine = devices
        .iter()
        .find(|device| device["id"] == facts["installation_id"]);
    let number = response.get("versionNumber").unwrap_or(&Value::Null);
    let version = integer(number).map(|_| number);
    json!({
        "available":true,
        "versionNumber":version,
        "devices":devices,
        "deviceCount":count(response.get("deviceCount").unwrap_or(&Value::Null)),
        "stateCounts":state_counts(response.get("stateCounts").unwrap_or(&Value::Null)),
        "inactiveDeviceCount":count(response.get("inactiveDeviceCount").unwrap_or(&Value::Null)),
        "thisDevice":mine,
    })
}

fn shown<'a>(value: &'a Value, otherwise: &'a str) -> &'a str {
    value
        .as_str()
        .filter(|value| !value.is_empty())
        .unwrap_or(otherwise)
}

fn python_number(value: &Value) -> String {
    integer(value).unwrap_or_else(|| "None".to_owned())
}

fn live_version(live: &Value, ack: &Value, delivery: &Value) -> String {
    let Some(version) = live["version"]
        .as_str()
        .filter(|version| !version.is_empty())
    else {
        return "none".to_owned();
    };
    if delivery["available"] == true
        && live["numbered"] != true
        && ack["status"] == "applied"
        && ack["currentVersion"] == true
        && delivery["thisDevice"]["state"] == "applied"
    {
        if let Some(cloud_version) = integer(&delivery["versionNumber"]).filter(|v| v != version) {
            return format!("{cloud_version} (bundle {version})");
        }
    }
    version.to_owned()
}

fn render(payload: &Value) -> String {
    let local = &payload["local"];
    let live = &payload["live"];
    let ack = &payload["lastAck"];
    let delivery = &payload["delivery"];
    let mut lines = vec![
        if local.is_object() {
            format!(
                "Local policy: {} ({} rules)",
                shown(&local["documentId"], ""),
                python_number(&local["rules"])
            )
        } else {
            "Local policy: none".to_owned()
        },
        format!("Live version: {}", live_version(live, ack, delivery)),
        format!("Mode: {}", shown(&live["mode"], "unknown")),
        format!("Last sync: {}", shown(&payload["lastSync"], "never")),
        format!(
            "Last ACK: {}{}{}",
            shown(&ack["status"], "none"),
            ack["appliedAt"]
                .as_str()
                .map_or_else(String::new, |value| format!(" at {value}")),
            if ack["currentVersion"] == true || ack["status"].is_null() {
                ""
            } else {
                " (older version)"
            }
        ),
        format!(
            "Rejection: {}{}",
            shown(&payload["rejectionReason"], "none"),
            payload["rejectionRuleId"]
                .as_str()
                .map_or_else(String::new, |value| format!(" (rule {value})"))
        ),
    ];
    if let Some(message) = payload["rejectionMessage"].as_str() {
        lines.push(format!("  {message}"));
    }
    if delivery["available"] == true {
        let devices = delivery["devices"]
            .as_array()
            .map_or(&[][..], Vec::as_slice);
        let fallback_counts = || {
            STATES.map(|state| {
                devices
                    .iter()
                    .filter(|item| item["state"] == state)
                    .count()
                    .to_string()
            })
        };
        let states = state_counts(&delivery["stateCounts"])
            .map_or_else(fallback_counts, |counts| {
                STATES.map(|state| python_number(&counts[state]))
            });
        let inactive = integer(&delivery["inactiveDeviceCount"])
            .filter(|count| count != "0")
            .map_or_else(String::new, |count| {
                let plural = if count == "1" { "" } else { "s" };
                format!(" ({count} inactive device{plural} not counted)")
            });
        lines.push(format!(
            "Cloud version {}: {} applied, {} pending, {} rejected{inactive}",
            python_number(&delivery["versionNumber"]),
            states[0],
            states[1],
            states[2]
        ));
        let mine = &delivery["thisDevice"];
        if mine.is_object() {
            let reason = mine["reason"]
                .as_str()
                .map_or_else(String::new, |reason| format!(" ({reason})"));
            lines.push(format!(
                "This device: {}{reason}",
                shown(&mine["state"], "None")
            ));
        }
    } else {
        lines.push(format!(
            "Cloud delivery: unavailable ({})",
            shown(&delivery["reason"], "None")
        ));
    }
    lines.join("\n")
}

// A passive display operation has no Guard-home access, lease, or authority
// effects. A verified bundled scanner helper can project these supplied facts
// without starting a second resident or borrowing the selected runtime's role.
pub(crate) const DISPLAY_FEATURE: &str = "native-policy-passive-display-v1";
pub(crate) const COMMAND: &str = "policy-passive-display";
const SCHEMA: &str = "guard.policy-passive-display.v1";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DisplayRequest {
    schema: String,
    operation: String,
    facts: Value,
}

pub(crate) fn project(bytes: &[u8]) -> Result<Value, String> {
    use sha2::{Digest, Sha256};
    const INVALID: &str = "policy_passive_display_invalid";
    if bytes.len() > crate::MAX_NATIVE_REQUEST_BYTES {
        return Err(INVALID.to_owned());
    }
    let input: DisplayRequest = serde_json::from_slice(bytes).map_err(|_| INVALID.to_owned())?;
    if input.schema != SCHEMA || !input.facts.is_object() {
        return Err(INVALID.to_owned());
    }
    let result = match input.operation.as_str() {
        "report" => dispatch(&input.facts).map_err(str::to_owned)?,
        "local" => project_local(&input.facts),
        "delivery" => project_delivery(&input.facts),
        "render" => json!({"text":render(&input.facts)}),
        _ => return Err(INVALID.to_owned()),
    };
    let reply = json!({
        "schema": SCHEMA,
        "request_sha256": format!("{:x}", Sha256::digest(bytes)),
        "operation":input.operation,
        "result":result
    });
    if serde_json::to_vec(&reply)
        .map_err(|_| INVALID.to_owned())?
        .len()
        >= crate::MAX_NATIVE_RESPONSE_BYTES
    {
        return Err(INVALID.to_owned());
    }
    Ok(reply)
}

#[cfg(test)]
#[path = "policy_delivery_status_tests.rs"]
mod tests;
