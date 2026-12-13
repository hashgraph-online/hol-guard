//! Queue a PostToolUse receipt, a completed activity, or both in that order.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{queued_payload, signals, with_writer, HookEvidenceWriterActionV1, WriterError};
use crate::edge_receipt::queue_post_tool_evidence;

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct PostToolActivity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    payload: Option<Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    receipt: Option<Map<String, Value>>,
    /// Client acknowledgement consumed by the launcher before reaching the writer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discovery_recorded: Option<bool>,
}

impl PostToolActivity {
    /// A single item has an equivalent operation on the older writer wire.
    pub(crate) fn into_submission(
        mut self,
        allow_combined: bool,
    ) -> Option<HookEvidenceWriterActionV1> {
        let discovery_recorded = self.discovery_recorded.take();
        if !allow_combined && discovery_recorded.is_some() {
            return None;
        }
        match (&self.harness, &self.event, &self.payload, &self.receipt) {
            (None, None, None, Some(_)) => self
                .receipt
                .map(|receipt| HookEvidenceWriterActionV1::SubmitNativeDecisionReceipt { receipt }),
            (Some(_), Some(_), Some(_), receipt) if allow_combined || receipt.is_none() => {
                if discovery_recorded == Some(true) {
                    Some(HookEvidenceWriterActionV1::SubmitRemainingPostToolActivity(
                        self,
                    ))
                } else {
                    Some(HookEvidenceWriterActionV1::SubmitPostToolActivity(self))
                }
            }
            _ => None,
        }
    }

    pub(super) fn submit(
        &self,
        home: &Path,
        source: &str,
        record_discovery: bool,
    ) -> Result<Value, WriterError> {
        if self.discovery_recorded.is_some() {
            return Err(WriterError(
                "invalid_post_tool_activity",
                "discovery acknowledgement requires launcher translation".to_owned(),
            ));
        }
        let activity = match (&self.harness, &self.event, &self.payload) {
            (Some(harness), Some(event), Some(payload)) => Some((harness, event, payload)),
            (None, None, None) if self.receipt.is_some() => None,
            _ => {
                return Err(WriterError(
                    "invalid_post_tool_activity",
                    "a post-tool submission requires a receipt or a complete activity".to_owned(),
                ));
            }
        };
        let (queued, reported) = with_writer(home, source, |resident| {
            let receipt_queued = self
                .receipt
                .as_ref()
                .is_some_and(|receipt| resident.writer.submit_native_decision_receipt(receipt));
            // A completed execution is still recorded if its receipt is refused.
            let queued = activity.map_or(receipt_queued, |(harness, event, payload)| {
                queue_post_tool_evidence(
                    &resident.writer,
                    harness,
                    event,
                    payload,
                    record_discovery,
                )
                .1
            });
            (queued, signals(resident))
        })
        .map_err(|error| WriterError("writer_unavailable", error.to_string()))?;
        Ok(queued_payload(queued, reported))
    }
}
