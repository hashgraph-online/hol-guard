//! Settle read-only outage responses before the daemon emits activity.
use super::{
    attach_structured_outage, outage_documents, overlay_action, watch_continues, Value, DELIVERY,
    INVALID, PROJECTION,
};
use serde_json::{json, Map};

/// Build the read-only resident call from exactly the same event as the
/// standalone renderer. Neither attempt owns the separate activity handoff.
pub(super) fn resident(facts: &Value) -> Result<Value, String> {
    let mut params = facts["fallback"].as_object().ok_or(INVALID)?.clone();
    let harness = params
        .remove("harness")
        .filter(Value::is_string)
        .ok_or(INVALID)?;
    params.remove("record_pre_tool_activity");
    params.insert("record_post_tool_activity".into(), Value::Bool(false));
    params.remove("workspace");
    if params.get("include_structured_outage") == Some(&Value::Bool(true)) {
        if let Some(path) = facts["workspace"]
            .as_str()
            .filter(|path| std::path::Path::new(path).is_absolute())
        {
            params.insert("workspace".into(), json!(path));
        }
    } else {
        params.remove("include_structured_outage");
    }
    let kind = super::offline::UNAVAILABLE_KINDS[usize::from(params.contains_key("failure_code"))];
    Ok(json!({"op":"resident", "kind":kind, "harness":harness, "params":params}))
}

// Only a missing legacy delivery may trigger another probe. Malformed ones stay null.
fn checked_delivery(mut document: Value) -> Value {
    if let Some(claimed) = document.get_mut(DELIVERY).map(Value::take) {
        let mut row = Map::from_iter([("response".into(), document["response"].clone())]);
        if let Some(overlay) = document[PROJECTION].as_object() {
            let attached = attach_structured_outage(&mut row, overlay.clone());
            if attached.is_ok() && row.get(DELIVERY) == Some(&claimed) {
                document[DELIVERY] = claimed;
            }
        }
    }
    document
}

pub(super) fn settle(
    facts: &Value,
    event: &str,
    document: Value,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let mut document = checked_delivery(document);
    let Some(request) = facts.get("fallback").and_then(Value::as_object) else {
        return Ok(document);
    };
    let harness = request
        .get("harness")
        .and_then(Value::as_str)
        .ok_or(INVALID)?;
    let row = document.as_object_mut().ok_or(INVALID)?;
    if watch_continues(event, request) && row.get("watch_continue") != Some(&Value::Bool(true)) {
        // Only a matching, identified answer reaches settlement. Older
        // residents may omit the Watch stamp, so render it on this pipe.
        let replacement = if facts.get("refresh").is_some() {
            super::response(harness, event, false, request)?
        } else {
            call(json!({"op":"watch"}))?["value"].take()
        };
        if replacement.is_object() {
            row.insert("response".into(), replacement);
            row.insert("watch_continue".into(), Value::Bool(true));
            // A delivery is attached to exactly one answer, even if the new
            // Watch response happens to compare equal to the old one.
            if row.get(DELIVERY).is_some_and(Value::is_object) {
                row.remove(DELIVERY);
            }
        }
    }
    if request.get("include_structured_outage") != Some(&Value::Bool(true)) {
        return Ok(document);
    }
    if row.get(DELIVERY).is_some_and(Value::is_object) {
        return Ok(document);
    }
    // Invalid complete replies stay closed. Only an older renderer which
    // omitted delivery entirely may trigger another read-only probe.
    let action = if row.contains_key(DELIVERY) {
        "offline"
    } else if let Some(projection) = row.get(PROJECTION).and_then(Value::as_object) {
        overlay_action(!projection.is_empty(), projection.is_empty(), false, false)
    } else {
        let probe = call(json!({"op":"overlay"}))?;
        super::probe_action(&probe)
    };
    let overlay = outage_documents()
        .into_iter()
        .find_map(|(name, fields)| (name == action).then_some(fields))
        .unwrap_or_else(|| crate::hook_direct::pi::outage_overlay(harness, event, None));
    attach_structured_outage(row, overlay)?;
    Ok(document)
}
