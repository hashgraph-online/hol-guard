//! Resident-owned ordering for a final PreToolUse evidence handoff.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{queued_payload, signals, with_writer, WriterError};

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

pub(super) fn submit(
    guard_home: &Path,
    source: &str,
    request: &FinalPreToolActivity,
) -> Result<Value, WriterError> {
    let activity = super::pre_tool::PreToolActivity::from_parts(
        &request.harness,
        &request.payload,
        &request.response,
        &request.receipt_id,
        request.settled,
    );
    let queued = with_writer(guard_home, source, |resident| {
        let receipt_queued = request
            .receipt
            .as_ref()
            .map(|value| resident.writer.submit_native_decision_receipt(value))
            .unwrap_or(true);
        let activity_queued = if receipt_queued {
            activity.submit_to_writer(resident.writer.as_ref())?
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
