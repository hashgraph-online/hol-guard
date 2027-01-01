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
        message_digest, new_failure_id, recording_note, run, saved_note, spool, RECORD_BUDGET_MS,
        UNAUTHORIZED_KIND,
    },
    HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA,
};
use guard_command::contained_stage_clock as stage_clock;

use crate::contained_box_facts as box_facts;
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
    /// This run's record, saved once the run is authorized to start. Its id
    /// tags the box's denials for the run.
    pub(super) run: Option<run::ContainedRun>,
    /// Whether `run` was saved, so a run that fails before its command
    /// starts removes it.
    pub(super) run_saved: bool,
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
        .map_or(Delivery::Unconfirmed, |reply| delivery(&reply))
    })
}

/// What became of a record sent to the live resident.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    /// The resident queued the event.
    Queued,
    /// The resident answered and refused the request.
    Refused,
    /// No answer, or one that does not say either way: the resident may
    /// still have queued it.
    Unconfirmed,
}

/// [`run`], recording a failure through `send`, which reports what the
/// resident did with the record.
pub(super) fn run_with(
    args: &[String],
    send: impl FnMut(&Path, &[u8], Instant) -> Delivery,
) -> i32 {
    stage_clock::reset();
    box_facts::reset();
    let mut signals = super::process::Signals::install();
    // Only the CLI attaches a publisher channel and a per-command timeout.
    let (args, cli) = match args {
        [flag, seconds, rest @ ..] if flag == "--cli-timeout-seconds" => {
            let Some(limit) = seconds.parse::<u64>().ok().filter(|seconds| *seconds > 0) else {
                return print(&Failure::unauthorized(), None);
            };
            signals.run_seconds = limit.min(86_400);
            (rest, true)
        }
        _ => (args, false),
    };
    let Some(arguments) = Arguments::parse(args) else {
        return print(&Failure::unauthorized(), None);
    };
    let mut seen = Seen {
        run: new_failure_id().map(|run_id| {
            run::ContainedRun::started(
                run_id,
                Timestamp::now_utc().isoformat(),
                &arguments.harness,
                "unknown",
                crate::contained_denial_collector::now_ms(),
            )
        }),
        ..Seen::default()
    };
    let started = Instant::now();
    let failure = match super::sink(&arguments, cli, &signals, &mut seen) {
        Ok(code) => {
            finished(&arguments, &seen, code, started, signals.tagged());
            return code;
        }
        Err(failure) => failure,
    };
    if signals.launched() {
        // The command ran, then the run failed: a later step was refused or
        // timed out. The run still counts, ended with the failure's code.
        finished(
            &arguments,
            &seen,
            failure.exit_code,
            started,
            signals.tagged(),
        );
    } else if seen.run_saved {
        if let Some(saved) = &seen.run {
            run::forget(&arguments.guard_home, saved);
        }
    }
    record_failure(&arguments, &mut seen, &failure, send)
}

/// Record `failure` with the resident, or save it for its writer, then
/// print it: the exit code.
pub(super) fn record_failure(
    arguments: &Arguments,
    seen: &mut Seen,
    failure: &Failure,
    mut send: impl FnMut(&Path, &[u8], Instant) -> Delivery,
) -> i32 {
    let occurred_at = Timestamp::now_utc().isoformat();
    name_the_site(&mut seen.diagnosis, failure);
    seen.failure_id = new_failure_id();
    seen.diagnosis.message_digest = Some(message_digest(failure.digest_text()));
    let state_base = arguments.guard_home.join(STATE_DIRECTORY);
    let deadline = Instant::now() + RECORD_BUDGET;
    let send_body = |seen: &Seen, send: &mut dyn FnMut(&Path, &[u8], Instant) -> Delivery| {
        request(arguments, seen, failure).map_or(Delivery::Unconfirmed, |body| {
            send(&state_base, &body, deadline)
        })
    };
    let mut delivery = send_body(seen, &mut send);
    if delivery == Delivery::Refused {
        // An older resident refuses a diagnosis field it does not know, so a
        // refused record is offered once more without the digest, inside the
        // same budget. An unconfirmed send is not retried: the resident may
        // have queued it, and a second copy would be a second event.
        seen.diagnosis.message_digest = None;
        delivery = send_body(seen, &mut send);
    }
    let recorded = delivery == Delivery::Queued;
    let note = if recorded {
        recording_note(true)
    } else {
        saved_note(save(arguments, seen, failure, occurred_at))
    };
    print(failure, Some(note))
}

/// Save the record of a run authorized to start, before its command runs,
/// so a run that never reports its exit is still recorded.
pub(super) fn started(arguments: &Arguments, seen: &mut Seen) {
    if let Some(run) = &mut seen.run {
        if let Some(kind) = &seen.kind {
            kind.clone_into(&mut run.kind);
        }
        run.authorize(crate::contained_denial_collector::now_ms());
        seen.run_saved = run::record(&arguments.guard_home, run);
    }
}

/// Remove the record of a run that never started its command.
#[cfg(windows)]
pub(super) fn forget(arguments: &Arguments, saved: &run::ContainedRun) {
    run::forget(&arguments.guard_home, saved);
}

/// Save the record of a run whose command ran to an exit, replacing its
/// started copy. It never waits on the resident and never prints: a run that
/// finished says nothing more to the agent than its own output and exit code.
fn finished(arguments: &Arguments, seen: &Seen, code: i32, started: Instant, tagged: bool) {
    let Some(run) = seen.run.clone() else {
        return;
    };
    let kind = seen.kind.clone().unwrap_or_else(|| run.kind.clone());
    let record = run.finished(
        Timestamp::now_utc().isoformat(),
        &kind,
        code,
        started.elapsed().as_millis(),
        crate::contained_denial_collector::now_ms(),
        tagged,
    );
    let record = record
        .with_stages(stage_clock::snapshot())
        .with_box_facts(box_facts::snapshot());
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
            // An older resident sharing this home reads saved records with
            // unknown fields refused and deletes them, so the saved copy
            // leaves out the message digest only the live request carries.
            diagnosis: Diagnosis {
                message_digest: None,
                ..seen.diagnosis.clone()
            },
            failure_id: seen.failure_id.clone(),
        },
    )
}

/// Put the refusal site on the diagnosis's cause, ahead of the authority ask's own code when it
/// has one, so the recorded event says which of the shared-code refusals fired.
pub(super) fn name_the_site(diagnosis: &mut Diagnosis, failure: &Failure) {
    if let Some(site) = failure.site {
        diagnosis.cause = Some(match diagnosis.cause.take() {
            Some(cause) => format!("{site}:{cause}"),
            None => site.to_owned(),
        });
    }
}

/// Print `failure` and the note on its record; `None` when there was
/// nowhere to record it.
pub(super) fn print(failure: &Failure, note: Option<&str>) -> i32 {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{}: {}", failure.reason, failure.message);
    if let Some(site) = failure.site {
        let _ = writeln!(stderr, "Cause: {site}");
        if let Some(sentence) = super::causes::sentence(site) {
            let _ = writeln!(stderr, "{sentence}");
        }
    }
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

impl Failure {
    /// A failure whose message is `fixed: detail`, where only `fixed` never
    /// changes.
    pub(super) fn at_site(reason: &str, fixed: String, detail: impl std::fmt::Display) -> Self {
        let mut failure = Self::new(reason, format!("{fixed}: {detail}"));
        failure.fixed_part = Some(fixed);
        failure
    }

    /// The text a diagnosis digests: the fixed part when there is one.
    fn digest_text(&self) -> &str {
        self.fixed_part.as_deref().unwrap_or(&self.message)
    }
}

/// What the resident's reply says it did with the record: queued only when
/// it says so, refused only when it answered with a status other than `ok`.
fn delivery(reply: &[u8]) -> Delivery {
    let Ok(reply) = serde_json::from_slice::<Value>(reply) else {
        return Delivery::Unconfirmed;
    };
    match reply.get("status").and_then(Value::as_str) {
        Some("ok") if reply.pointer("/payload/queued") == Some(&Value::Bool(true)) => {
            Delivery::Queued
        }
        Some(status) if status != "ok" => Delivery::Refused,
        _ => Delivery::Unconfirmed,
    }
}

#[cfg(all(test, unix))]
#[path = "contained_workspace_sink_failure_record_tests.rs"]
mod tests;
