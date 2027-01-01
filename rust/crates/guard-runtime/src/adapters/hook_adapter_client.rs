//! Select a bounded ordered query and bind a reply to each read-only attempt.
//! The host keeps the original tag references and the connector environment.
use crate::resident_query_driver::{emit, identifier, receive};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(crate) const FEATURE: &str = "ordered-adapter-client-v4";
pub(crate) const COMMAND: &str = "ordered-adapter-client";
const LIMIT: usize = 4 * 1024 * 1024 + 64 * 1024;
const INVALID: &str = "native_hook_adapter_request_invalid";
const UNAVAILABLE: &str = "native_hook_adapter_unavailable";
const BAD_REPLY: &str = "native_hook_adapter_payload_invalid";
const TOO_LARGE: &str = "native_hook_adapter_request_too_large";

fn settle(reply: &Value, request: &Value, digest: &str) -> Value {
    if reply["schema"] != guard_contracts::HOOK_ADAPTER_RESULT_SCHEMA
        || reply["request_id"] != request["request_id"]
        || reply["request_sha256"] != digest
    {
        return json!({"error":UNAVAILABLE});
    }
    let payload = &reply["payload"];
    let code = reply["code"].as_str().unwrap_or_default();
    if reply["status"] == "error" {
        if payload.as_object().is_some_and(|o| o.len() == 1) {
            match code {
                "native_hook_adapter_cline_payload" if payload["message"].is_string() => {
                    return json!({"message":payload["message"]})
                }
                "native_hook_adapter_unsupported_harness"
                    if payload["harness"].is_string()
                        && payload["harness"] == request["query"]["harness"] =>
                {
                    return json!({"unsupported":payload["harness"]})
                }
                _ => {}
            }
        }
        let known = code.strip_prefix("native_hook_adapter_").is_some_and(|s| {
            (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        });
        return json!({"error":if known{code}else{UNAVAILABLE}});
    }
    if reply["status"] != "ok" || code != "ok" || payload.is_null() {
        return json!({"error":BAD_REPLY});
    }
    // Tag references are valid only in the sender's original codec. Select
    // its decoder here, after binding both the operation and the reply.
    let text_only = payload
        .as_object()
        .is_some_and(|obj| obj.len() == 1 && obj.contains_key("text"));
    let decode = match request["query"]["kind"].as_str() {
        Some("action_envelope") if envelope(payload) => "ordered",
        Some("prepare_payload") if ordered_keys(payload).is_some() => "ordered",
        Some("command_text") if text_only => "text",
        Some("workspace_label") if text_only && payload["text"].is_string() => "plain",
        _ => return json!({"error":BAD_REPLY}),
    };
    json!({"decode":decode})
}

fn ordered_keys(payload: &Value) -> Option<std::collections::BTreeSet<&str>> {
    let values = payload.as_array()?;
    if values.first()? != &guard_command::hook_adapter_value::wire_contract()["map"]
        || values.len() % 2 == 0
    {
        return None;
    }
    let keys: std::collections::BTreeSet<_> = values
        .iter()
        .skip(1)
        .step_by(2)
        .map(Value::as_str)
        .collect::<Option<_>>()?;
    (keys.len() == values.len() / 2).then_some(keys)
}

fn envelope(payload: &Value) -> bool {
    let Some(keys) = ordered_keys(payload) else {
        return false;
    };
    let fields = guard_command::hook_adapter_envelope::envelope_fields();
    keys.len() == fields.len() && fields.iter().all(|name| keys.contains(name.as_str()))
}

fn layout(shape: &str, mode: &str, transport: &Value) -> Result<Value, String> {
    let (fixed, tagged) = match (shape, mode) {
        ("review", "review" | "connector") => {
            (json!({"event_name":transport["review_event"]}), "payload")
        }
        ("envelope", "adapter") => (json!({"kind":"action_envelope"}), "payload"),
        ("text", "adapter") => (json!({"kind":"command_text"}), "tool_input"),
        ("plain", "adapter") => (json!({"kind":"workspace_label"}), ""),
        ("prepare", "adapter") => (json!({"kind":"prepare_payload"}), "payload"),
        _ => return Err(INVALID.into()),
    };
    Ok(json!({"fixed":fixed,"tagged":tagged}))
}

fn retry(failure: &Value) -> Option<f64> {
    let delay = match failure["code"].as_str() {
        Some("native_client_timed_out" | "native_client_deadline_exceeded") => return None,
        Some(crate::managed_resident::RESTART_CIRCUIT_OPEN) => failure["hold"].as_f64()?,
        _ => 0.0,
    };
    (delay >= 0.0 && failure["remaining"].as_f64()? >= delay + 1.0).then_some(delay)
}

/// Decide what may cross the store boundary before measuring the frame.
/// The host retains the original tagged values, credentials and tool input.
fn queue_fields(facts: &Value) -> Result<Value, String> {
    let mut plan = super::review_request::queue_input();
    let exact = facts["exact_token"].as_str().is_some_and(|value| {
        !crate::claude_hook_bridge_render::py_strip(value).is_empty() && !value.trim().is_empty()
    });
    if super::review_request::allow_package_key(exact, !facts["once_only_reason"].is_null()) {
        plan["copy"]
            .as_array_mut()
            .ok_or(INVALID)?
            .push(json!("package_approval"));
    } else {
        plan["fixed"]["package_approval"] = Value::Null;
    }
    Ok(json!({"copy":plan["copy"],"fixed":plan["fixed"]}))
}

fn delivery(facts: &Value) -> Value {
    let mut result = json!({"prepared":true});
    // Pick one available store entry point before any mutation. A missing
    // result cannot authorize a second submission through the older method.
    if let Some(methods) = facts.get("methods").and_then(Value::as_array) {
        result["method"] = json!(["queue_native_review_pause_effect", "queue_native_review"]
            .into_iter()
            .find(|method| methods.iter().any(|name| name == *method)));
    }
    if facts["respond"] != true {
        return result;
    }
    if let Some(channel) = crate::resident_hook_handoff::checked_delivery(facts) {
        match channel["channel"].as_str() {
            Some("live_wait") => {
                if let Some(fields) = facts["payload"].as_object() {
                    result["wait"] = json!(crate::codex_live_wait_build::bridge_facts(
                        fields,
                        facts["workspace"].clone()
                    ));
                }
            }
            Some("notice") => result["notice_ms"] = channel["notice_reserve_ms"].clone(),
            _ => {}
        }
    }
    result
}

fn drive(
    mut ask: impl FnMut(Value) -> Result<Value, String>,
    initial: &Value,
) -> Result<Value, String> {
    if let Some(facts) = initial.get("delivery") {
        return Ok(json!({"channel":crate::resident_hook_handoff::checked_delivery(facts)}));
    }
    let mode = initial["mode"].as_str().ok_or(INVALID)?;
    if !matches!(mode, "review" | "connector" | "adapter") {
        return Err(INVALID.into());
    }
    let transport = super::transport();
    let shape = initial["shape"].as_str().ok_or(INVALID)?;
    let layout = layout(shape, mode, &transport)?;
    let plan = &transport[mode];
    let limit = transport["limit"]
        .as_u64()
        .ok_or(INVALID)?
        .checked_sub(plan["reserve"].as_u64().ok_or(INVALID)?)
        .ok_or(INVALID)?;
    let queue = initial.get("queue").filter(|_| mode != "adapter");
    let fields = queue.map(queue_fields).transpose()?;
    for flags in plan["attempts"].as_array().ok_or(INVALID)? {
        let mut spec = layout.clone();
        if flags[0] == true {
            if !matches!(shape, "review" | "envelope") {
                break;
            }
            spec["replace"] = transport["substitutions"].clone();
        }
        let mut built = ask(json!({"build":flags,"frame":plan["frame"],"limit":limit,
            "fields":fields,"layout":spec}))?;
        if built["missing"] == true {
            return Ok(json!({"error":if flags[0]==true{TOO_LARGE}else{INVALID}}));
        }
        if built["bytes"].as_u64().ok_or(INVALID)? > limit {
            continue;
        }
        if mode != "adapter" {
            return Ok(delivery(&initial["queue"]));
        }
        if built["cached"] == true {
            return Ok(json!({"cached":true}));
        }
        let mut request = plan["frame"].clone();
        request["query"] = built["query"].take();
        if request["query"]["kind"] != layout["fixed"]["kind"] {
            return Err(INVALID.into());
        }
        let (op, feature) = ("hook_adapter", guard_contracts::HOOK_ADAPTER_FEATURE);
        let mut delay = 0.0;
        for attempt in 0..2 {
            let id = identifier("hook-adapter")?;
            request["request_id"] = json!(id);
            let digest = super::request_digest(&request)?;
            let reply = ask(
                json!({"send":id,"delay":delay,"operation":op,"required_feature":feature,"response_schema":transport["result"]}),
            )?;
            if !reply["response"].is_null() {
                return Ok(settle(&reply["response"], &request, &digest));
            }
            if attempt != 0 {
                break;
            }
            let Some(wait) = retry(&reply) else { break };
            delay = wait;
        }
        return Ok(json!({"error":UNAVAILABLE}));
    }
    Ok(json!({"error":TOO_LARGE}))
}

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let initial = receive(&mut input, LIMIT)?;
    let result = drive(
        |step| {
            emit(&mut output, json!({"request":step}), LIMIT)?;
            receive(&mut input, LIMIT)
        },
        &initial,
    )?;
    emit(&mut output, json!({"result":result}), LIMIT)
}
