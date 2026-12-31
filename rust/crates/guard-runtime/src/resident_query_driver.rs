//! One bounded query to the resident selected by the host. The driver holds
//! the original identity until the reply is checked, including during upgrades.

use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};

pub(crate) const FEATURE: &str = "resident-query-driver-v1";
pub(crate) const COMMAND: &str = "resident-query-driver";
const LIMIT: usize = 4 * 1024 * 1024;
const INVALID: &str = "resident_query_frame_invalid";

pub(crate) fn receive(input: &mut impl BufRead, limit: usize) -> Result<Value, String> {
    receive_with(input, limit, crate::strict_json_value)
}

pub(crate) fn receive_with(
    input: &mut impl BufRead,
    limit: usize,
    parse: impl FnOnce(&[u8]) -> Result<Value, String>,
) -> Result<Value, String> {
    let mut frame = Vec::new();
    input
        .take(limit as u64 + 1)
        .read_until(b'\n', &mut frame)
        .map_err(|_| INVALID)?;
    if frame.len() > limit || !frame.ends_with(b"\n") {
        return Err(INVALID.into());
    }
    parse(&frame)
}

pub(crate) fn emit(output: &mut impl Write, frame: Value, limit: usize) -> Result<(), String> {
    let bytes = serde_json::to_vec(&frame).map_err(|_| INVALID)?;
    if bytes.len() >= limit {
        return Err(INVALID.into());
    }
    output
        .write_all(&bytes)
        .and_then(|()| output.write_all(b"\n"))
        .and_then(|()| output.flush())
        .map_err(|_| INVALID.into())
}

pub(crate) fn identifier(prefix: &str) -> Result<String, String> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| INVALID)?;
    Ok(format!("{prefix}-{}", hex::encode(nonce)))
}

fn conforms(spec: &Value, value: &Value) -> bool {
    if let Some(values) = spec.as_array() {
        return value.is_string() && values.contains(value);
    }
    if let Some(fields) = spec.as_object() {
        return value.as_object().is_some_and(|object| {
            object.len() == fields.len()
                && fields
                    .iter()
                    .all(|(name, rule)| object.get(name).is_some_and(|item| conforms(rule, item)))
        });
    }
    let Some(kind) = spec.as_str() else {
        return false;
    };
    if value.is_null() {
        return matches!(kind, "object?" | "string?" | "boolean?");
    }
    match kind {
        "object" | "object?" => value.is_object(),
        "string" | "string?" => value.is_string(),
        "boolean" | "boolean?" => value.is_boolean(),
        "array" => value.is_array(),
        "integer" => value.is_i64() || value.is_u64(),
        _ => false,
    }
}

const UNAVAILABLE: &str = "native_hook_artifact_compose_unavailable";
const BAD_REQUEST: &str = "native_hook_artifact_compose_request_invalid";
const BAD_REPLY: &str = "native_hook_artifact_compose_payload_invalid";

fn settle(reply: &Value, id: &str, digest: &str, wire: &Value, spec: &Value) -> Value {
    if reply["schema"] != wire["result_schema"]
        || reply["request_id"] != id
        || reply["request_sha256"] != digest
    {
        return json!({"error": UNAVAILABLE});
    }
    let payload = &reply["payload"];
    let code = reply["code"].as_str().unwrap_or_default();
    if reply["status"] == "error" {
        if code == "native_hook_artifact_compose_validation_refused"
            && payload["error_type"] == "ValueError"
        {
            if let Some(message) = payload["message"]
                .as_str()
                .filter(|message| message.len() <= 4096)
            {
                return json!({"validation": message});
            }
        }
        let known = code
            .strip_prefix("native_hook_artifact_compose_")
            .is_some_and(|suffix| {
                (1..=64).contains(&suffix.len())
                    && suffix.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            });
        return json!({"error": if known { code } else { UNAVAILABLE }});
    }
    if reply["status"] != "ok" || code != "ok" || !conforms(&spec["answer"], payload) {
        return json!({"error": BAD_REPLY});
    }
    json!({"payload": payload})
}

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let mut facts = receive(&mut input, LIMIT)?;
    let wire = crate::hook_artifact_compose_transport::transport();
    let kind = facts["kind"].as_str().ok_or(INVALID)?.to_owned();
    let spec = &wire["queries"][&kind];
    let mut query = facts["fields"].take();
    let fields = query.as_object_mut().ok_or(INVALID)?;
    if !spec["fields"].as_array().is_some_and(|keys| {
        keys.len() == fields.len()
            && keys
                .iter()
                .all(|key| key.as_str().is_some_and(|name| fields.contains_key(name)))
    }) {
        return emit(
            &mut output,
            json!({"result": {"error": BAD_REQUEST}}),
            LIMIT,
        );
    }
    fields.insert("kind".into(), Value::String(kind));
    let id = identifier("hook-artifact-compose")?;
    let request = json!({"schema": wire["request_schema"], "request_id": id, "query": query});
    let digest = crate::hook_artifact_compose_op::material_digest(&request)?;
    let max = spec
        .get("max_request_bytes")
        .unwrap_or(&wire["max_request_bytes"]);
    emit(
        &mut output,
        json!({"send": {
            "operation": "hook_artifact_compose", "request": request,
            "required_feature": spec["feature"], "response_schema": wire["result_schema"],
            "max_request_bytes": max
        }}),
        LIMIT,
    )?;
    let response = receive(&mut input, LIMIT)?;
    let answer = settle(&response["response"], &id, &digest, &wire, spec);
    emit(&mut output, json!({"result": answer}), LIMIT)
}
