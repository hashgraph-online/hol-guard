//! How a contained run that failed ends: told to the agent and recorded with
//! Guard, so no failure is only an exit status in the agent's terminal.
//!
//! Every failure after the sink's arguments parse goes through [`finish`]. It
//! sends the failure to the live resident, which records a failed command
//! activity and a `contained_run_failed` event, then prints the reason and
//! what to do next. Arguments that do not parse never came from Guard's own
//! route, so they name no Guard home to record in.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::{Arguments, Failure};
use crate::codex_hook_bridge_direct::STATE_DIRECTORY;
use crate::hook_evidence_writer_op::HOOK_EVIDENCE_WRITER_REQUEST_SCHEMA;

/// How long the sink waits for the resident to take the record.
const RECORD_BUDGET: Duration = Duration::from_millis(500);
/// The kind recorded when the sink stopped before any receipt named one.
const UNAUTHORIZED_KIND: &str = "unauthorized";
const SOURCE: &str = "contained-workspace-sink";
// Neither note says what ran: a host step such as `git worktree add` can
// finish before a later step fails, and the reason above already says
// whether the action can be retried as it is or only its remaining part.
const RECORDED: &str = "HOL Guard recorded this contained run failure. Follow the note \
above; if the action fails the same way again, run `hol-guard doctor` and report the \
reason code.";
const UNRECORDED: &str = "HOL Guard could not record this contained run failure. Follow \
the note above, and run `hol-guard doctor` to check the Guard runtime.";

/// What the sink learned about the call before it failed.
#[derive(Default)]
pub(super) struct Seen {
    pub(super) payload: Option<Map<String, Value>>,
    pub(super) kind: Option<String>,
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
    let failure = match super::sink(&arguments, &signals, &mut seen) {
        Ok(code) => return code,
        Err(failure) => failure,
    };
    let state_base = arguments.guard_home.join(STATE_DIRECTORY);
    let recorded = request(&arguments, &seen, &failure)
        .is_some_and(|body| send(&state_base, &body, Instant::now() + RECORD_BUDGET));
    print(&failure, Some(recorded))
}

/// Print `failure` and what to do next; `None` when there was nowhere to
/// record it.
pub(super) fn print(failure: &Failure, recorded: Option<bool>) -> i32 {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{}: {}", failure.reason, failure.message);
    if let Some(recorded) = recorded {
        let _ = writeln!(stderr, "{}", if recorded { RECORDED } else { UNRECORDED });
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
