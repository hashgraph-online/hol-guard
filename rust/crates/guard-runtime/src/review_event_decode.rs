//! `review_event_decode` runner-authority kind: authenticate one stored
//! Review outbox event for Cloud delivery.
//!
//! `runtime/review_event_delivery.py` reads the outbox row and projects the
//! decoded event for Cloud. What it asks here is whether the row's integrity
//! digest, envelope and payload agree, and what immutable request snapshot
//! the row carries.
//!
//! The request is `{"row": {...}}`: the stored row's columns. It answers
//! `{"event": {...}}` with the decoded snapshot (JSON text fields parsed), the
//! continuation snapshot for delivery, the terminal continuation fields, the
//! native replay discriminator, the sequences and the Cloud wire event type,
//! or `{"reason": str, "message":
//! str}` naming why the row is quarantined.

use serde_json::{json, Map, Value};

use crate::guard_store_json::py_strip;
use crate::guard_store_outbox_decode::decode_checked;
use crate::guard_store_outbox_identity::{
    continuation_correlation, is_continuation_capability, validated_continuation_snapshot,
};
use crate::runner_authority_detector::args_object;
use crate::runner_authority_op::{KindResult, ERR_INVALID};

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let row = args_object(args)?
        .get("row")
        .and_then(Value::as_object)
        .ok_or(ERR_INVALID)?;
    Ok(match decode_checked(row) {
        Ok(event) => {
            let Some(terminal_fields) = terminal_fields(event.continuation_result.as_ref()) else {
                return Ok(json!({
                    "reason": "continuation_result_invalid",
                    "message": "Stored Review event continuation result is invalid.",
                }));
            };
            let snapshot = Value::Object(event.snapshot);
            let continuation = continuation_snapshot(&snapshot);
            json!({
                "event": {
                    // Older delivery clients still read this field.
                    "continuation_result": event.continuation_result,
                    "continuation_snapshot": continuation,
                    "event_id": event.event_id,
                    "wire_event_type": wire_event_type(&event.event_type),
                    "event_type": event.event_type,
                    "native_replay": event.native_replay,
                    "request_sequence": event.request_sequence,
                    "snapshot": snapshot,
                    "stream_sequence": event.stream_sequence,
                    "terminal_fields": terminal_fields,
                }
            })
        }
        Err(refusal) => json!({ "reason": refusal.reason, "message": refusal.message }),
    })
}

fn terminal_fields(result: Option<&Map<String, Value>>) -> Option<Value> {
    let Some(result) = result else {
        return Some(json!({}));
    };
    let capability = result.get("capability")?.as_str()?;
    if !is_continuation_capability(capability) {
        return None;
    }
    Some(json!({
        "continuationCapability": capability,
        "localUpdatedAt": result.get("completedAt")?,
        "continuationResult": result,
    }))
}

/// Resolve the frozen snapshot for delivery while leaving the stored row intact.
fn continuation_snapshot(snapshot: &Value) -> Option<Value> {
    let frozen = &snapshot["continuation_snapshot_json"];
    if !frozen.is_null() {
        return validated_continuation_snapshot(frozen).map(Value::Object);
    }
    let request_id = py_strip(snapshot["request_id"].as_str()?);
    let harness = py_strip(snapshot["harness"].as_str().unwrap_or_default()).to_lowercase();
    let capability = crate::guard_store_approval_request::non_resumable_capability(&harness);
    let correlation = continuation_correlation(snapshot, &Value::Null, request_id)?;
    Some(json!({
        "correlationId": correlation,
        "capability": capability,
        "hookAttached": false,
        "opaqueTargetId": null,
        "waitDeadline": null,
    }))
}

/// The Cloud event type a stored event type is delivered as.
fn wire_event_type(event_type: &str) -> String {
    match event_type.strip_prefix("review.continuation.") {
        Some(status) => format!("continuation_{status}"),
        None if event_type == "review.request.resolved" => "request_resolved".to_owned(),
        None => "request_created".to_owned(),
    }
}

#[cfg(test)]
#[path = "review_event_decode_tests.rs"]
mod tests;
