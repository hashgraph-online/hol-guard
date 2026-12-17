//! Resident-owned ordering for a final PreToolUse evidence handoff.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{pre_tool::PreToolActivity, queued_payload, signals, with_writer, WriterError};

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct FinalPreToolActivity {
    harness: String,
    payload: Map<String, Value>,
    response: Map<String, Value>,
    #[serde(default)]
    receipt: Option<Map<String, Value>>,
    #[serde(default)]
    receipt_id: Option<String>,
    #[serde(default)]
    settled: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct EdgeEvidence {
    receipt: Option<Map<String, Value>>,
    receipt_recorded: bool,
    activity: Option<EdgeActivity>,
    activity_recorded: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct EdgeActivity {
    harness: String,
    payload: Map<String, Value>,
    response: Map<String, Value>,
    settled: bool,
}

/// Finish only the evidence still owned by the daemon. The link always comes
/// from this request's receipt, including when the edge already recorded it.
pub(super) fn submit_edge(
    guard_home: &Path,
    source: &str,
    request: &EdgeEvidence,
) -> Result<Value, WriterError> {
    let activity = request
        .activity
        .as_ref()
        .filter(|_| !request.activity_recorded)
        .map(|activity| {
            let receipt_id = request
                .receipt
                .as_ref()
                .and_then(|receipt| receipt.get("decision_id")?.as_str())
                .map(str::to_owned);
            PreToolActivity::from_parts(
                &activity.harness,
                &activity.payload,
                &activity.response,
                &receipt_id,
                activity.settled,
            )
        });
    let receipt = request
        .receipt
        .as_ref()
        .filter(|_| !request.receipt_recorded);
    queue(guard_home, source, receipt, activity.as_ref())
}

pub(super) fn submit(
    guard_home: &Path,
    source: &str,
    request: &FinalPreToolActivity,
) -> Result<Value, WriterError> {
    let activity = PreToolActivity::from_parts(
        &request.harness,
        &request.payload,
        &request.response,
        &request.receipt_id,
        request.settled,
    );
    queue(
        guard_home,
        source,
        request.receipt.as_ref(),
        Some(&activity),
    )
}

fn queue(
    guard_home: &Path,
    source: &str,
    receipt: Option<&Map<String, Value>>,
    activity: Option<&PreToolActivity>,
) -> Result<Value, WriterError> {
    if receipt.is_none() && activity.is_none() {
        return Ok(super::refused_payload(guard_home));
    }
    let queued = with_writer(guard_home, source, |resident| {
        let receipt_queued = receipt
            .map(|value| resident.writer.submit_native_decision_receipt(value))
            .unwrap_or(true);
        let activity_queued = if receipt_queued {
            match activity {
                Some(activity) => activity.submit_to_writer(resident.writer.as_ref())?,
                None => true,
            }
        } else {
            false
        };
        Ok::<_, WriterError>((activity_queued, receipt_queued, signals(resident)))
    })
    .map_err(|error| WriterError("writer_unavailable", error.to_string()))??;
    let (activity_queued, receipt_queued, reported) = queued;
    let mut payload = match queued_payload(activity_queued, reported) {
        Value::Object(payload) => payload,
        _ => unreachable!("final pre-tool evidence payload is an object"),
    };
    payload.insert("receipt_queued".to_owned(), Value::Bool(receipt_queued));
    Ok(Value::Object(payload))
}
