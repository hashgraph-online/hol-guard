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
//! starts one, and it never waits on a writer that is busy starting. A
//! failure the resident does not take in time is saved for the writer to
//! record later (see [`spool`]) instead of being lost.
//!
//! The record also says why authority was unavailable when the sink knows:
//! the resident client's failure code, the direct lane's defer reason and
//! how long the authority ask took. A run refused as unavailable is
//! otherwise impossible to tell apart from any other refusal.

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
/// The record request takes a `diagnosis`, and a failure the resident does
/// not take is saved for its writer.
pub(crate) const RECORD_DIAGNOSIS_FEATURE: &str = "native-contained-failure-record-v2";
/// The longest authority ask a diagnosis reports, in milliseconds.
const MAX_ELAPSED_MS: u64 = 10 * 60 * 1000;
pub(crate) const RECORD_BUDGET_MS: u64 = 500;
pub(crate) const UNAUTHORIZED_KIND: &str = "unauthorized";
const INVALID: &str = "contained_failure_record_invalid";
const RECORDED: &str = "HOL Guard recorded this contained run failure. Follow the note \
above; if the action fails the same way again, run `hol-guard doctor` and report the \
reason code.";
const UNRECORDED: &str = "HOL Guard could not record this contained run failure. Follow \
the note above, and run `hol-guard doctor` to check the Guard runtime.";
const SAVED: &str = "HOL Guard saved this contained run failure and will record it when \
its local service catches up. Follow the note above; if the action fails the same way \
again, run `hol-guard doctor` and report the reason code.";

pub(crate) fn client_contract() -> Value {
    json!({
        "command": RECORD_COMMAND,
        "feature": RECORD_FEATURE,
        "diagnosis": RECORD_DIAGNOSIS_FEATURE,
        "budget_ms": 3000,
        "output_limit": 2048,
        "codes": ["cause", "direct_defer"],
        "code_pattern": "[a-z0-9_.:-]{1,64}",
        "max_elapsed_ms": MAX_ELAPSED_MS,
        "legacy": {
            "action": "submit_contained_failure",
            "timeout_ms": RECORD_BUDGET_MS,
            "fields": ["harness", "kind", "reason_code", "exit_code", "payload"],
            "unauthorized": UNAUTHORIZED_KIND,
            "notes": [recording_note(false), recording_note(true)]
        }
    })
}

pub(crate) fn recording_note(recorded: bool) -> &'static str {
    if recorded {
        RECORDED
    } else {
        UNRECORDED
    }
}

/// The note for a failure the resident did not take: saved, or lost.
pub(crate) fn saved_note(saved: bool) -> &'static str {
    if saved {
        SAVED
    } else {
        UNRECORDED
    }
}

/// Why authority was unavailable, as far as the sink knows. Every field is a
/// fixed code or a number: no command text, path or payload value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Diagnosis {
    /// The resident client's failure code for the last authority ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cause: Option<String>,
    /// Why the resident's direct lane deferred the ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) direct_defer: Option<String>,
    /// How long the authority ask took.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) authority_elapsed_ms: Option<u64>,
    /// The first twelve hex digits of the SHA-256 of the failure's message.
    /// Many sites stop a run with one reason code, and most messages are
    /// fixed text, so the digest names the site without carrying the text,
    /// which can include a path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) message_digest: Option<String>,
}

/// How many hex digits of the message hash a diagnosis keeps.
const MESSAGE_DIGEST_LENGTH: usize = 12;

/// The digest a diagnosis keeps for `message`.
pub(crate) fn message_digest(message: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = hex::encode(Sha256::digest(message.as_bytes()));
    digest.truncate(MESSAGE_DIGEST_LENGTH);
    digest
}

impl Diagnosis {
    pub(crate) fn is_empty(&self) -> bool {
        self == &Self::default()
    }

    pub(crate) fn is_valid(&self) -> bool {
        [&self.cause, &self.direct_defer]
            .into_iter()
            .flatten()
            .all(|code| is_name(code))
            && self
                .authority_elapsed_ms
                .is_none_or(|elapsed| elapsed <= MAX_ELAPSED_MS)
            && self.message_digest.as_deref().is_none_or(|digest| {
                digest.len() == MESSAGE_DIGEST_LENGTH
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
    }
}

/// The `contained_run_failed` event payload.
pub(crate) fn failure_event(
    harness: &str,
    kind: &str,
    reason_code: &str,
    exit_code: i32,
    diagnosis: &Diagnosis,
    failure_id: Option<&str>,
) -> Map<String, Value> {
    let mut event = Map::new();
    if let Some(id) = failure_id {
        event.insert("failure_id".to_owned(), json!(id));
    }
    event.insert("harness".to_owned(), json!(harness));
    event.insert("kind".to_owned(), json!(kind));
    event.insert("reason_code".to_owned(), json!(reason_code));
    event.insert("exit_code".to_owned(), json!(exit_code));
    if let Some(cause) = &diagnosis.cause {
        event.insert("cause".to_owned(), json!(cause));
    }
    if let Some(defer) = &diagnosis.direct_defer {
        event.insert("direct_defer".to_owned(), json!(defer));
    }
    if let Some(elapsed) = diagnosis.authority_elapsed_ms {
        event.insert("authority_elapsed_ms".to_owned(), json!(elapsed));
    }
    if let Some(digest) = &diagnosis.message_digest {
        event.insert("message_digest".to_owned(), json!(digest));
    }
    event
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
    #[serde(default)]
    diagnosis: Diagnosis,
}

#[derive(Debug, PartialEq, Eq)]
enum Recording {
    Recorded,
    /// The resident did not take it; it was saved for the writer.
    Saved,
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
        Recording::Saved => json!({"note": saved_note(true)}),
        Recording::Unrecorded => json!({"note": recording_note(false)}),
        Recording::LegacyRoute => json!({"use_legacy_route": true}),
    };
    serde_json::to_vec(&answer).map_err(|_| INVALID.to_owned())
}

/// A contained run the runtime itself refused, recorded from the process that
/// refused it: the note to print under the failure's own text.
#[cfg(windows)]
pub(crate) fn record_refusal(
    guard_home: &Path,
    source: &str,
    [harness, kind, reason_code]: [&str; 3],
    exit_code: i32,
    message: &str,
    payload: Map<String, Value>,
) -> &'static str {
    let request = RecordRequest {
        guard_home: guard_home.to_string_lossy().into_owned(),
        source: source.to_owned(),
        harness: harness.to_owned(),
        required_execution_profile: Some(json!(kind)),
        reason_code: reason_code.to_owned(),
        exit_code,
        payload: Some(payload),
        budget_ms: RECORD_BUDGET_MS,
        diagnosis: Diagnosis {
            message_digest: Some(message_digest(message)),
            ..Diagnosis::default()
        },
    };
    match report(request, send_to_live_resident_reporting) {
        Recording::Recorded => recording_note(true),
        Recording::Saved => saved_note(true),
        Recording::Unrecorded | Recording::LegacyRoute => recording_note(false),
    }
}

/// Submit the already-settled failure at most once. Lost or unbound replies
/// cannot authorize a replay, or say that evidence made it to the writer.
fn report(
    request: RecordRequest,
    send: impl FnOnce(&Path, &[u8], Instant) -> Result<Vec<u8>, DirectMiss>,
) -> Recording {
    let home = Path::new(&request.guard_home).to_path_buf();
    if !home.is_absolute() {
        return Recording::Unrecorded;
    }
    let kind = request
        .required_execution_profile
        .as_ref()
        .and_then(Value::as_str)
        .filter(|kind| !kind.is_empty())
        .unwrap_or(UNAUTHORIZED_KIND)
        .to_owned();
    let failure_id = new_failure_id();
    // Taken before the send, so a failure saved after a slow miss keeps the
    // time it happened.
    let saved = spool::SpooledFailure {
        occurred_at: Timestamp::now_utc().isoformat(),
        harness: request.harness.clone(),
        kind: kind.clone(),
        reason_code: request.reason_code.clone(),
        exit_code: request.exit_code,
        diagnosis: request.diagnosis.clone(),
        failure_id: failure_id.clone(),
    };
    // A miss saves the failure for the writer; only a failure that cannot be
    // saved either takes the miss's own answer.
    let missed = |otherwise: Recording| {
        if spool::spool(&home, &saved) {
            Recording::Saved
        } else {
            otherwise
        }
    };
    match send_live(request, kind, failure_id, &home, send) {
        Recording::Recorded => Recording::Recorded,
        otherwise => missed(otherwise),
    }
}

fn send_live(
    request: RecordRequest,
    kind: String,
    failure_id: Option<String>,
    home: &Path,
    send: impl FnOnce(&Path, &[u8], Instant) -> Result<Vec<u8>, DirectMiss>,
) -> Recording {
    let budget_ms = request.budget_ms.min(RECORD_BUDGET_MS);
    if budget_ms == 0 {
        return Recording::LegacyRoute;
    }
    let deadline = Instant::now() + Duration::from_millis(budget_ms);
    let mut nonce = [0; 16];
    if getrandom::fill(&mut nonce).is_err() {
        return Recording::Unrecorded;
    }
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
            diagnosis: request.diagnosis,
            failure_id,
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
    #[serde(default, skip_serializing_if = "Diagnosis::is_empty")]
    diagnosis: Diagnosis,
    /// Names this failure across its live attempt and any saved copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure_id: Option<String>,
}

/// A fresh id for one failure, shared by its live attempt and saved copy.
pub(crate) fn new_failure_id() -> Option<String> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).ok()?;
    Some(hex::encode(id))
}

pub(crate) fn is_failure_id(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn is_name(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_NAME_BYTES && text.bytes().all(|b| b.is_ascii_graphic())
}

impl ContainedFailure {
    pub(super) fn submit(&self, home: &Path) -> Result<Value, WriterError> {
        if ![&self.harness, &self.kind, &self.reason_code]
            .into_iter()
            .all(|name| is_name(name))
            || !self.diagnosis.is_valid()
            || !self.failure_id.as_deref().is_none_or(is_failure_id)
        {
            return Err(WriterError(
                "invalid_contained_failure",
                "a contained failure names its harness, kind and reason code".to_owned(),
            ));
        }
        let occurred_at = Timestamp::now_utc().isoformat();
        let event = failure_event(
            &self.harness,
            &self.kind,
            &self.reason_code,
            self.exit_code,
            &self.diagnosis,
            self.failure_id.as_deref(),
        );
        let failed = self.payload.as_ref().map(|payload| {
            let mut failed = payload.clone();
            failed.insert("hook_event_name".to_owned(), json!(FAILURE_EVENT));
            failed.insert("exit_code".to_owned(), json!(self.exit_code));
            failed
        });
        let recorded = record_live_with_fatal(home, |writer| {
            let dropped = writer.settlement().dropped;
            let activity = failed.as_ref().is_some_and(|failed| {
                queue_post_tool_activity(writer, &self.harness, FAILURE_EVENT, failed)
            });
            let event = writer.submit_guard_event(CONTAINED_RUN_FAILED_EVENT, event, &occurred_at);
            if event {
                // A saved copy of this failure then waits for this writer to
                // store it, instead of being handed over again.
                if let Some(id) = &self.failure_id {
                    spool::remember_taken(id, writer, dropped);
                }
            }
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

#[path = "hook_evidence_contained_failure_spool.rs"]
pub(crate) mod spool;

#[path = "hook_evidence_contained_run.rs"]
pub(crate) mod run;

#[cfg(test)]
#[path = "hook_evidence_contained_failure_tests.rs"]
mod tests;
