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

use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use guard_command::hook_evidence_writer::CONTAINED_RUN_FAILED_EVENT;
use guard_command::local_supply_chain::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::{
    queued_payload, record_live_with_fatal, HookEvidenceWriterActionV1,
    HookEvidenceWriterRequestV1, WriterError, HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
    HOOK_EVIDENCE_WRITER_RESULT_SCHEMA, MAX_REQUEST_BYTES,
};
use crate::codex_hook_bridge_direct_resident::{send_to_live_resident_reporting, DirectMiss};
use crate::edge_receipt::queue_post_tool_activity;
use crate::package_authority_op::request_digest_with_limit;

/// The post-tool event a failed run is recorded as.
const FAILURE_EVENT: &str = "PostToolUseFailure";
/// The longest harness, kind or reason code the event carries.
const MAX_NAME_BYTES: usize = 128;
pub(crate) const RECORD_COMMAND: &str = "contained-failure-record";
pub(crate) const RECORD_FEATURE: &str = "native-contained-failure-record-v1";
pub(crate) const RECORD_BUDGET_MS: u64 = 500;
pub(crate) const UNAUTHORIZED_KIND: &str = "unauthorized";
const INVALID: &str = "contained_failure_record_invalid";
const RECORDED: &str = "HOL Guard recorded this contained run failure. Follow the note \
above; if the action fails the same way again, run `hol-guard doctor` and report the \
reason code.";
const UNRECORDED: &str = "HOL Guard could not record this contained run failure. Follow \
the note above, and run `hol-guard doctor` to check the Guard runtime.";

pub(crate) fn recording_note(recorded: bool) -> &'static str {
    if recorded {
        RECORDED
    } else {
        UNRECORDED
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordRequest {
    guard_home: String,
    source: String,
    harness: String,
    required_execution_profile: Option<Value>,
    reason_code: String,
    exit_code: i32,
    payload: Option<Map<String, Value>>,
    budget_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Recording {
    Recorded,
    Unrecorded,
    LegacyRoute,
}

pub(crate) fn run_record_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID.to_owned())?;
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(INVALID.to_owned());
    }
    let request: RecordRequest = serde_json::from_slice(&bytes).map_err(|_| INVALID.to_owned())?;
    let answer = match report(request, send_to_live_resident_reporting) {
        Recording::Recorded => json!({"note": recording_note(true)}),
        Recording::Unrecorded => json!({"note": recording_note(false)}),
        Recording::LegacyRoute => json!({"use_legacy_route": true}),
    };
    serde_json::to_vec(&answer).map_err(|_| INVALID.to_owned())
}

/// Submit the already-settled failure at most once. Lost or unbound replies
/// cannot authorize a replay, or say that evidence made it to the writer.
fn report(
    request: RecordRequest,
    send: impl FnOnce(&Path, &[u8], Instant) -> Result<Vec<u8>, DirectMiss>,
) -> Recording {
    let home = Path::new(&request.guard_home);
    let budget_ms = request.budget_ms.min(RECORD_BUDGET_MS);
    if !home.is_absolute() {
        return Recording::Unrecorded;
    }
    if budget_ms == 0 {
        return Recording::LegacyRoute;
    }
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let mut nonce = [0; 16];
    if getrandom::fill(&mut nonce).is_err() {
        return Recording::Unrecorded;
    }
    let kind = request
        .required_execution_profile
        .as_ref()
        .and_then(Value::as_str)
        .filter(|kind| !kind.is_empty())
        .unwrap_or(UNAUTHORIZED_KIND)
        .to_owned();
    let state_base = home.join(crate::codex_hook_bridge_direct::STATE_DIRECTORY);
    let wire = HookEvidenceWriterRequestV1 {
        schema: HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA.to_owned(),
        request_id: format!("hook-evidence-writer-{}", hex::encode(nonce)),
        guard_home: request.guard_home,
        source: request.source,
        store_fatal_ack: None,
        action: HookEvidenceWriterActionV1::SubmitContainedFailure(ContainedFailure {
            harness: request.harness,
            kind,
            reason_code: request.reason_code,
            exit_code: request.exit_code,
            payload: request.payload,
        }),
    };
    let Ok(digest) = request_digest_with_limit(&wire, MAX_REQUEST_BYTES) else {
        return Recording::Unrecorded;
    };
    let Ok(body) = serde_json::to_vec(&json!({
        "operation": "hook_evidence_writer",
        "deadline_budget_ms": budget_ms,
        "request": wire,
    })) else {
        return Recording::Unrecorded;
    };
    if body.len() > MAX_REQUEST_BYTES {
        return Recording::Unrecorded;
    }
    if Instant::now() >= deadline {
        return Recording::LegacyRoute;
    }
    match send(&state_base, &body, deadline) {
        // Discovery did not send anything. The existing managed Python
        // client may still be able to reach a resident from another build.
        Err(DirectMiss::NoState | DirectMiss::NoResident | DirectMiss::Late) => {
            Recording::LegacyRoute
        }
        Ok(reply)
            if crate::strict_json_value(&reply).is_ok_and(|reply| {
                reply["schema"] == HOOK_EVIDENCE_WRITER_RESULT_SCHEMA
                    && reply["request_id"] == wire.request_id
                    && reply["request_sha256"] == digest
                    && reply["status"] == "ok"
                    && reply["code"] == "ok"
                    && reply["payload"]["queued"] == true
            }) =>
        {
            Recording::Recorded
        }
        _ => Recording::Unrecorded,
    }
}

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
        let recorded = record_live_with_fatal(home, |writer| {
            let activity = failed.as_ref().is_some_and(|failed| {
                queue_post_tool_activity(writer, &self.harness, FAILURE_EVENT, failed)
            });
            let event = writer.submit_guard_event(CONTAINED_RUN_FAILED_EVENT, event, &occurred_at);
            (activity, event)
        });
        // The live writer's pending store failure rides on this reply as on
        // any submission, so the fallback client starts its recovery here.
        let ((activity, event), fatal) = recorded.unwrap_or(((false, false), Value::Null));
        let mut reply = queued_payload(event, (0, fatal));
        reply["activity_queued"] = Value::Bool(activity);
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_projects_the_failure_and_accepts_only_its_bound_receipt() {
        let home = tempfile::tempdir().unwrap();
        for (profile, kind, response, expected) in [
            (
                json!("pytest-v1"),
                "pytest-v1",
                Ok(true),
                Recording::Recorded,
            ),
            (json!(""), "unauthorized", Ok(false), Recording::Unrecorded),
            (
                json!({}),
                "unauthorized",
                Err(DirectMiss::Send),
                Recording::Unrecorded,
            ),
            (
                json!({}),
                "unauthorized",
                Err(DirectMiss::NoResident),
                Recording::LegacyRoute,
            ),
            (
                json!({}),
                "unauthorized",
                Err(DirectMiss::Late),
                Recording::LegacyRoute,
            ),
        ] {
            let request = RecordRequest {
                guard_home: home.path().display().to_string(),
                source: "fixture".to_owned(),
                harness: "omp".to_owned(),
                required_execution_profile: Some(profile),
                reason_code: "fixture_denial".to_owned(),
                exit_code: 126,
                payload: None,
                budget_ms: 9_000,
            };
            let recorded = report(request, |directory, body, _deadline| {
                assert_eq!(directory, home.path().join("native-runtime"));
                let envelope: Value = serde_json::from_slice(body).unwrap();
                assert_eq!(envelope["operation"], "hook_evidence_writer");
                assert_eq!(envelope["deadline_budget_ms"], 500);
                assert_eq!(envelope["request"]["action"], "submit_contained_failure");
                assert_eq!(envelope["request"]["source"], "fixture");
                assert_eq!(envelope["request"]["kind"], kind);
                assert_eq!(envelope["request"]["reason_code"], "fixture_denial");
                assert_eq!(envelope["request"]["exit_code"], 126);
                assert!(envelope["request"]
                    .get("required_execution_profile")
                    .is_none());
                let wire: HookEvidenceWriterRequestV1 =
                    serde_json::from_value(envelope["request"].clone()).unwrap();
                let digest = request_digest_with_limit(&wire, MAX_REQUEST_BYTES).unwrap();
                response.map(|bound| {
                    serde_json::to_vec(&json!({
                        "schema": HOOK_EVIDENCE_WRITER_RESULT_SCHEMA,
                        "request_id": wire.request_id,
                        "request_sha256": if bound { digest.as_str() } else { "another request" },
                        "status": "ok",
                        "code": "ok",
                        "payload": {"queued": true},
                    }))
                    .unwrap()
                })
            });
            assert_eq!(recorded, expected);
        }
    }
}
