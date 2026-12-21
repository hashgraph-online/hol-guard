//! The direct queue retains refused evidence, so admission must distinguish
//! a terminal invalid record from one the writer can take later.

use crate::hook_direct_evidence::DirectEvidenceQueue;
use guard_command::hook_evidence_writer::{EvidenceSubmission, RuntimeHookEvidenceWriter};
use serde_json::Value;
use std::path::Path;

use super::{
    post_succeeded, writer_op, PreToolActivity, DIRECT_ACTIVITY_RECORDED, DIRECT_RECEIPT_RECORDED,
};

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DirectActivityProgress {
    pub(crate) terminal: bool,
    discovery_done: bool,
    discovery_accepted: bool,
}

impl DirectActivityProgress {
    pub(crate) fn pending(self, record: &Value, requested: bool) -> bool {
        requested
            && record.get(DIRECT_ACTIVITY_RECORDED) != Some(&Value::Bool(true))
            && !self.terminal
    }

    /// Legacy wire pages do not carry a discovery cursor. Once a direct
    /// writer accepts part of a post answer, do not export a still-pending
    /// answer which an older client could submit again from scratch.
    pub(crate) fn partial_post(self, record: &Value, requested: bool) -> bool {
        self.pending(record, requested)
            && record.get("event").and_then(Value::as_str) == Some("PostToolUse")
            && (self.discovery_accepted
                || record.get(DIRECT_ACTIVITY_RECORDED) == Some(&Value::Bool(true)))
    }
}

/// Attempt the remaining direct activity once, after its receipt was taken
/// when one exists. Return true only for a newly accepted activity.
pub(crate) fn submit(
    writer: &RuntimeHookEvidenceWriter,
    record: &Value,
    progress: &mut DirectActivityProgress,
) -> bool {
    submit_with(
        record,
        progress,
        |harness, name, payload| writer.submit_composio_discovery_outcome(harness, name, payload),
        |request| {
            writer.submit_command_activity_outcome(
                request.harness,
                request.event,
                request.payload,
                request.succeeded,
                request.policy_action,
                request.receipt_id,
                request.prompted,
                request.approval_reuse_status,
            )
        },
    )
}

struct ActivityRequest<'a> {
    harness: &'a str,
    event: &'a str,
    payload: &'a serde_json::Map<String, Value>,
    succeeded: bool,
    policy_action: Option<&'a str>,
    receipt_id: Option<&'a str>,
    prompted: bool,
    approval_reuse_status: &'a str,
}

fn submit_with(
    record: &Value,
    progress: &mut DirectActivityProgress,
    mut submit_discovery: impl FnMut(&str, &str, &serde_json::Map<String, Value>) -> EvidenceSubmission,
    mut submit_activity: impl FnMut(ActivityRequest<'_>) -> EvidenceSubmission,
) -> bool {
    let event = record.get("event").and_then(Value::as_str);
    let (Some(harness), Some(payload)) = (
        record.get("harness").and_then(Value::as_str),
        record.get("payload").and_then(Value::as_object),
    ) else {
        progress.terminal = true;
        progress.discovery_done = true;
        return false;
    };
    if event == Some("PostToolUse") && !progress.discovery_done {
        let discovery = if post_succeeded(payload) {
            payload
                .get("tool_name")
                .and_then(Value::as_str)
                .map_or(EvidenceSubmission::NotApplicable, |name| {
                    submit_discovery(harness, name, payload)
                })
        } else {
            EvidenceSubmission::NotApplicable
        };
        if discovery == EvidenceSubmission::Retryable {
            // Discovery precedes activity, including on a retry.
            return false;
        }
        progress.discovery_done = true;
        progress.discovery_accepted = discovery == EvidenceSubmission::Accepted;
    }
    if progress.terminal || record.get(DIRECT_ACTIVITY_RECORDED) == Some(&Value::Bool(true)) {
        return false;
    }
    let outcome = match event {
        Some("PreToolUse") => {
            let Some(activity) = record
                .get("harness_response")
                .and_then(Value::as_object)
                .and_then(PreToolActivity::of)
            else {
                progress.terminal = true;
                return false;
            };
            let receipt_id = record
                .get("receipt")
                .and_then(|receipt| receipt.get("decision_id"))
                .and_then(Value::as_str);
            submit_activity(ActivityRequest {
                harness,
                event: "PreToolUse",
                payload,
                succeeded: true,
                policy_action: activity.policy_action.as_deref(),
                receipt_id,
                prompted: activity.prompted,
                approval_reuse_status: &activity.approval_reuse_status,
            })
        }
        Some("PostToolUse") => submit_activity(ActivityRequest {
            harness,
            event: "PostToolUse",
            payload,
            succeeded: post_succeeded(payload),
            policy_action: None,
            receipt_id: None,
            prompted: false,
            approval_reuse_status: "not-applicable",
        }),
        _ => EvidenceSubmission::NotApplicable,
    };
    match outcome {
        EvidenceSubmission::Accepted => true,
        EvidenceSubmission::Terminal | EvidenceSubmission::NotApplicable => {
            progress.terminal = true;
            false
        }
        EvidenceSubmission::Retryable => false,
    }
}

/// Queue a direct answer's `evidence` for the drain, recording its receipt
/// and then, with `record_activity`, its command activity first when a writer
/// already runs for `guard_home`. The record carries `receipt_recorded` and
/// `activity_recorded` only for what that writer accepted; the drain records
/// the rest, which starts the writer when none runs. False when the
/// queue cannot hold the record: nothing was queued or recorded, so the
/// daemon answering the hook records it once.
pub(crate) fn offer_direct(
    queue: &DirectEvidenceQueue,
    guard_home: &Path,
    evidence: Value,
    record_activity: bool,
) -> bool {
    if !evidence.get("receipt").is_some_and(Value::is_object) {
        return queue.offer_answer(evidence, record_activity);
    }
    let mut pending = Some(evidence);
    let queued = writer_op::record_direct(guard_home, |writer| {
        pending.take().is_some_and(|record| {
            let markers = [DIRECT_RECEIPT_RECORDED, DIRECT_ACTIVITY_RECORDED];
            queue
                .try_offer_recorded_with_progress(
                    record,
                    &markers,
                    record_activity,
                    |record, activity_allowed| {
                        let mut progress = DirectActivityProgress::default();
                        let Some(receipt) = record.get("receipt").and_then(Value::as_object) else {
                            return (0, progress);
                        };
                        if !writer.submit_native_decision_receipt(receipt) {
                            return (0, progress);
                        }
                        let mut record = record.clone();
                        if let Some(fields) = record.as_object_mut() {
                            fields.remove(DIRECT_ACTIVITY_RECORDED);
                        }
                        let accepted = record_activity
                            && activity_allowed
                            && submit(writer, &record, &mut progress);
                        (1 + usize::from(accepted), progress)
                    },
                )
                .is_ok()
        })
    });
    queued.unwrap_or_else(|| {
        pending.is_some_and(|record| queue.offer_answer(record, record_activity))
    })
}

#[cfg(test)]
#[path = "edge_receipt_direct_activity_tests.rs"]
mod tests;
