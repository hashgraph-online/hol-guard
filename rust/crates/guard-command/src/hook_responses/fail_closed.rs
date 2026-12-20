//! Fixed hook envelopes used when the native renderer is unavailable.
//!
//! The JSON contract is shared with the daemon adapter. Keeping the template
//! expansion here lets the native renderer answer the outage path without
//! making Python choose a harness envelope.

use std::sync::OnceLock;

use serde_json::{Map, Value};

const CONTRACT: &str = include_str!(
    "../../../../../src/codex_plugin_scanner/guard/contracts/hook-fail-closed-envelopes.v1.json"
);

fn contract() -> &'static Value {
    static DOCUMENT: OnceLock<Value> = OnceLock::new();
    DOCUMENT
        .get_or_init(|| serde_json::from_str(CONTRACT).expect("hook fail-closed contract parses"))
}

/// The bounded bridge's output mode when delivery of a reviewed hook fails.
pub fn cli_bridge_outage(harness: &str) -> Option<&'static str> {
    contract()["cli_bridge_outage"].get(harness)?.as_str()
}

fn compact_event(event: &str) -> String {
    event.trim().to_ascii_lowercase().replace(['_', '-'], "")
}

/// The fixed envelope kind for a failed hook at this event.
pub fn event_kind(event: &str) -> &'static str {
    let document = contract();
    let compact = compact_event(event);
    document["events"]
        .get(&compact)
        .and_then(Value::as_str)
        .or_else(|| {
            document["event_prefixes"].as_object().and_then(|prefixes| {
                prefixes
                    .iter()
                    .find(|(prefix, _)| compact.starts_with(prefix.as_str()))
                    .and_then(|(_, value)| value.as_str())
            })
        })
        .unwrap_or("lifecycle")
}

fn fill(value: &Value, reason: &str, reason_code: &str, event: &str) -> Value {
    match value {
        Value::String(text) => match text.as_str() {
            "$reason" => Value::String(reason.to_owned()),
            "$reason_code" => Value::String(reason_code.to_owned()),
            "$event_name" => Value::String(event.to_owned()),
            _ => value.clone(),
        },
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), fill(value, reason, reason_code, event)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|value| fill(value, reason, reason_code, event))
                .collect(),
        ),
        _ => value.clone(),
    }
}

/// Render the contract's fixed response for a harness and event.
pub fn response(
    harness: &str,
    event: &str,
    reason: &str,
    reason_code: &str,
    prompt_reason: Option<&str>,
) -> Result<Map<String, Value>, &'static str> {
    let document = contract();
    let response_kind = event_kind(event);
    let selected_reason = if response_kind == "prompt" {
        prompt_reason
            .filter(|value| !value.is_empty())
            .or_else(|| document["defaults"]["prompt_reason"].as_str())
            .unwrap_or(reason)
    } else {
        reason
    };
    let envelopes = document["envelopes"]
        .get(response_kind)
        .and_then(Value::as_object)
        .ok_or("native_hook_render_invalid")?;
    let template = envelopes
        .get(&super::canonical_hook_harness(harness))
        .or_else(|| envelopes.get("*"))
        .ok_or("native_hook_render_invalid")?;
    fill(template, selected_reason, reason_code, event)
        .as_object()
        .cloned()
        .ok_or("native_hook_render_invalid")
}

/// A failed queue write has no approval or original verdict to deliver.
pub fn review_queue_failed(harness: &str) -> Result<Map<String, Value>, &'static str> {
    let mut verdict = contract()["review_queue_failed"]
        .as_object()
        .cloned()
        .ok_or("native_hook_render_invalid")?;
    for (key, value) in [
        ("decision", "deny"),
        ("minimum_action", "block"),
        ("policy_action", "block"),
    ] {
        verdict.insert(key.to_owned(), Value::String(value.to_owned()));
    }
    Ok(super::pre_tool(harness, &verdict))
}

/// Deny the expired attempt without spending its pending approval.
pub fn kept_for_retry(harness: &str) -> Result<Map<String, Value>, &'static str> {
    let retry = &contract()["kept_for_retry"];
    let text = |key: &str| retry[key].as_str().ok_or("native_hook_render_invalid");
    response(
        harness,
        "PreToolUse",
        text("reason")?,
        text("reason_code")?,
        None,
    )
}

/// Render the fixed PreToolUse deny for a verdict whose native response could
/// not be delivered. An allowed verdict is denied with the generic renderer
/// reason because the action was blocked by the missing response itself.
pub fn verdict_response(
    harness: &str,
    verdict: &Map<String, Value>,
) -> Result<Map<String, Value>, &'static str> {
    let document = contract();
    let default_reason = document["defaults"]["reason"]
        .as_str()
        .ok_or("native_hook_render_invalid")?;
    let default_code = document["defaults"]["reason_code"]
        .as_str()
        .ok_or("native_hook_render_invalid")?;
    let allowed = verdict.get("decision").and_then(Value::as_str) == Some("allow")
        && matches!(
            verdict.get("minimum_action").and_then(Value::as_str),
            Some("allow" | "warn")
        );
    let reason = if allowed {
        default_reason
    } else {
        verdict
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(default_reason)
    };
    let reason_code = if allowed {
        default_code
    } else {
        verdict
            .get("reason_code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(default_code)
    };
    response(harness, "PreToolUse", reason, reason_code, None)
}
