//! Record a contained run that failed.
//!
//! The workspace sink runs in the agent's shell, after the hook already
//! decided to contain the call. When it stops, the agent sees only its exit
//! status and one line of text. This records the same stop with Guard: a
//! failed command activity for the call and a `contained_run_failed` event
//! naming the harness, the containment kind and the reason code.
//!
//! The sink reaches the resident the way it asks for its receipt. Only a
//! writer already running for the home takes the record: the sink does not
//! know which store source the daemon built its writer from, so it never
//! starts one, and it never waits on a writer that is busy starting.

use std::path::Path;

use guard_command::hook_evidence_writer::CONTAINED_RUN_FAILED_EVENT;
use guard_command::local_supply_chain::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::{idle_signals, queued_payload, record_direct, WriterError};
use crate::edge_receipt::queue_post_tool_activity;

/// The post-tool event a failed run is recorded as.
const FAILURE_EVENT: &str = "PostToolUseFailure";
/// The longest harness, kind or reason code the event carries.
const MAX_NAME_BYTES: usize = 128;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContainedFailure {
    harness: String,
    kind: String,
    reason_code: String,
    exit_code: i32,
    /// The hook payload of the contained call, when the sink read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    payload: Option<Map<String, Value>>,
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_NAME_BYTES && text.bytes().all(|b| b.is_ascii_graphic())
}

impl ContainedFailure {
    pub(super) fn submit(&self, home: &Path) -> Result<Value, WriterError> {
        if ![&self.harness, &self.kind, &self.reason_code]
            .into_iter()
            .all(|name| is_name(name))
        {
            return Err(WriterError(
                "invalid_contained_failure",
                "a contained failure names its harness, kind and reason code".to_owned(),
            ));
        }
        let occurred_at = Timestamp::now_utc().isoformat();
        let Value::Object(event) = json!({
            "harness": self.harness,
            "kind": self.kind,
            "reason_code": self.reason_code,
            "exit_code": self.exit_code,
        }) else {
            unreachable!("object literal");
        };
        let failed = self.payload.as_ref().map(|payload| {
            let mut failed = payload.clone();
            failed.insert("hook_event_name".to_owned(), json!(FAILURE_EVENT));
            failed.insert("exit_code".to_owned(), json!(self.exit_code));
            failed
        });
        let recorded = record_direct(home, |writer| {
            let activity = failed.as_ref().is_some_and(|failed| {
                queue_post_tool_activity(writer, &self.harness, FAILURE_EVENT, failed)
            });
            let event = writer.submit_guard_event(CONTAINED_RUN_FAILED_EVENT, event, &occurred_at);
            (activity, event)
        });
        let (activity, event) = recorded.unwrap_or((false, false));
        let mut reply = queued_payload(event, idle_signals());
        reply["activity_queued"] = Value::Bool(activity);
        Ok(reply)
    }
}
