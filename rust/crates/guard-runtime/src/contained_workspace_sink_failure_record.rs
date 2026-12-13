//! How a contained run that failed ends: told to the agent and recorded with
//! Guard, so no failure is only an exit status in the agent's terminal.
//!
//! Every failure after the sink's arguments parse goes through [`finish`]. It
//! sends the failure to the live resident, which records a failed command
//! activity and a `contained_run_failed` event, then prints the reason and
//! what to do next. A failure the resident does not take in time is saved
//! for its writer to record later. Arguments that do not parse never came from Guard's own
//! route, so they name no Guard home to record in.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::{Arguments, Failure};
use crate::codex_hook_bridge_direct::STATE_DIRECTORY;
pub(super) use crate::hook_evidence_writer_op::contained_failure::Diagnosis;
use crate::hook_evidence_writer_op::{
    contained_failure::{
        new_failure_id, recording_note, run, saved_note, spool, RECORD_BUDGET_MS, UNAUTHORIZED_KIND,
    },
    HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
};
use guard_command::local_supply_chain::Timestamp;

/// How long the sink waits for the resident to take the record.
const RECORD_BUDGET: Duration = Duration::from_millis(RECORD_BUDGET_MS);
const SOURCE: &str = "contained-workspace-sink";
/// The cause a diagnosis names when neither the resident nor the daemon
/// answered the authority ask.
pub(super) const NO_ANSWER: &str = "authority_no_answer";

/// What the sink learned about the call before it failed.
#[derive(Default)]
pub(super) struct Seen {
    pub(super) payload: Option<Map<String, Value>>,
    pub(super) kind: Option<String>,
    pub(super) diagnosis: Diagnosis,
    /// Shared by the live record and a saved copy.
    pub(super) failure_id: Option<String>,
}

/// The containment kind a receipt names.
pub(super) fn kind(receipt: &Map<String, Value>) -> Option<String> {
    receipt
        .get("required_execution_profile")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// `contained-workspace-sink --harness H --guard-home G --workspace W
/// --request-file R --request-sha256 D --home HOME`: the exit code.
pub(crate) fn run(args: &[String]) -> i32 {
    run_with(args, |state_base, request, deadline| {
        crate::codex_hook_bridge_direct_resident::send_to_live_resident(
            state_base, request, deadline,
        )
        .is_some_and(|reply| queued(&reply))
    })
}

/// [`run`], recording a failure through `send`, which reports whether the
/// resident took the record.
pub(super) fn run_with(args: &[String], send: impl FnOnce(&Path, &[u8], Instant) -> bool) -> i32 {
    let signals = super::process::Signals::install();
    let Some(arguments) = Arguments::parse(args) else {
        return print(&Failure::unauthorized(), None);
    };
    let mut seen = Seen::default();
    let started = Instant::now();
    let failure = match super::sink(&arguments, &signals, &mut seen) {
        Ok(code) => {
            finished(&arguments, &seen, code, started);
            return code;
        }
        Err(failure) => failure,
    };
    let occurred_at = Timestamp::now_utc().isoformat();
    seen.failure_id = new_failure_id();
    let state_base = arguments.guard_home.join(STATE_DIRECTORY);
    let recorded = request(&arguments, &seen, &failure)
        .is_some_and(|body| send(&state_base, &body, Instant::now() + RECORD_BUDGET));
    let note = if recorded {
        recording_note(true)
    } else {
        saved_note(save(&arguments, &seen, &failure, occurred_at))
    };
    print(&failure, Some(note))
}

/// Save the record of a run whose command ran to an exit. It never waits on
/// the resident and never prints: a run that finished says nothing more to
/// the agent than its own output and exit code.
fn finished(arguments: &Arguments, seen: &Seen, code: i32, started: Instant) {
    let Some(run_id) = new_failure_id() else {
        return;
    };
    let record = run::ContainedRun::finished(
        run_id,
        Timestamp::now_utc().isoformat(),
        &arguments.harness,
        seen.kind.as_deref().unwrap_or("unknown"),
        code,
        started.elapsed().as_millis(),
    );
    let _ = run::record(&arguments.guard_home, &record);
}

/// Save a failure the resident did not take for its writer.
fn save(arguments: &Arguments, seen: &Seen, failure: &Failure, occurred_at: String) -> bool {
    spool::spool(
        &arguments.guard_home,
        &spool::SpooledFailure {
            occurred_at,
            harness: arguments.harness.clone(),
            kind: seen.kind.as_deref().unwrap_or(UNAUTHORIZED_KIND).to_owned(),
            reason_code: failure.reason.clone(),
            exit_code: failure.exit_code,
            diagnosis: seen.diagnosis.clone(),
            failure_id: seen.failure_id.clone(),
        },
    )
}

/// Print `failure` and the note on its record; `None` when there was
/// nowhere to record it.
pub(super) fn print(failure: &Failure, note: Option<&str>) -> i32 {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{}: {}", failure.reason, failure.message);
    if let Some(note) = note {
        let _ = writeln!(stderr, "{note}");
    }
    let _ = stderr.flush();
    failure.exit_code
}

/// The resident request that records `failure`.
pub(super) fn request(arguments: &Arguments, seen: &Seen, failure: &Failure) -> Option<Vec<u8>> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).ok()?;
    let mut request = json!({
        "schema": HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
        "request_id": hex::encode(id),
        "guard_home": arguments.guard_home.to_str()?,
        "source": SOURCE,
        "store_fatal_ack": Value::Null,
        "action": "submit_contained_failure",
        "harness": arguments.harness,
        "kind": seen.kind.as_deref().unwrap_or(UNAUTHORIZED_KIND),
        "reason_code": failure.reason,
        "exit_code": failure.exit_code,
    });
    if let Some(payload) = &seen.payload {
        request["payload"] = Value::Object(payload.clone());
    }
    if let Some(id) = &seen.failure_id {
        request["failure_id"] = json!(id);
    }
    if !seen.diagnosis.is_empty() {
        request["diagnosis"] = serde_json::to_value(&seen.diagnosis).ok()?;
    }
    let budget_ms = u64::try_from(RECORD_BUDGET.as_millis()).ok()?;
    serde_json::to_vec(&json!({
        "operation": "hook_evidence_writer",
        "deadline_budget_ms": budget_ms,
        "request": request,
    }))
    .ok()
}

/// Whether the resident's reply says it queued the event.
fn queued(reply: &[u8]) -> bool {
    serde_json::from_slice::<Value>(reply).is_ok_and(|reply| {
        reply.get("status").and_then(Value::as_str) == Some("ok")
            && reply.pointer("/payload/queued") == Some(&Value::Bool(true))
    })
}

#[cfg(test)]
#[path = "contained_workspace_sink_failure_record_tests.rs"]
mod tests;
