//! Complete an ordinary daemon review retry in the store's write transaction.

use guard_command::hook_responses::Object;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_native_review_consume::{settle, unix_millis};
use crate::hook_direct::saved_decision::{consume::reuse_response, render_approval};
use crate::native_admitted_call::{accepted, record_method, REVIEW_METHOD};

pub(crate) const METHOD: &str = "complete_native_review_reuse";
const INVALID: StoreError = StoreError::Invalid("native_review_reuse_completion_invalid");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayLaunch {
    workspace: Option<String>,
    home_dir: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminalReview {
    verdict: Object,
    payload: Map<String, Value>,
    relay_launch: Option<RelayLaunch>,
}

pub(crate) fn complete(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    complete_with_clock(connection, guard_home, args, unix_millis)
}

fn complete_with_clock(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
    clock: impl FnOnce() -> i64,
) -> StoreResult<Value> {
    if !args.flag("spend")? || args.flag("peek")? || args.raw("pause_plan").is_some() {
        return Err(INVALID);
    }
    let input = TerminalReview::deserialize(args.raw("terminal_review").ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    let harness = args.str("harness")?;
    let deadline = args
        .raw("spend_before_ms")
        .map(|_| args.int("spend_before_ms"))
        .transpose()?;

    connection.execute_batch("SAVEPOINT review_reuse_completion")?;
    let reuse = settle(connection, args)?;
    let response = match reuse.as_str() {
        Some(outcome @ ("allowed" | "blocked")) => reuse_response(
            harness,
            &input.verdict,
            outcome,
            |harness, verdict, status| Some(render_approval(harness, verdict, status)),
        )
        .ok_or(INVALID)?,
        Some("pending") => Value::Null,
        None if reuse.is_null() => Value::Null,
        _ => return Err(INVALID),
    };

    if accepted(response.get("approval_reuse_status")) {
        record_accepted(connection, guard_home, harness, args.str("now")?, input)?;
        if deadline.is_some_and(|bound| clock() >= bound) {
            connection.execute_batch(
                "ROLLBACK TO review_reuse_completion; RELEASE review_reuse_completion",
            )?;
            return Ok(json!({"reuse": "pending", "response": null}));
        }
    }
    connection.execute_batch("RELEASE review_reuse_completion")?;
    Ok(json!({"reuse": reuse, "response": response}))
}

fn record_accepted(
    connection: &Connection,
    guard_home: &str,
    harness: &str,
    now: &str,
    input: TerminalReview,
) -> StoreResult<()> {
    let mut evidence = json!({
        "harness": harness,
        "payload": input.payload,
        "approval_reuse_status": "accepted",
        "now": now,
    });
    if let Some(launch) = input.relay_launch {
        evidence["relay_call"] = json!({
            "workspace": launch.workspace,
            "home_dir": launch.home_dir,
            "payload": evidence["payload"],
        });
    }
    let evidence = evidence.as_object().ok_or(INVALID)?;
    // Receipt persistence has always been best effort. A failed witness
    // write rolls back its own effects, while leaving the settled verdict.
    connection.execute_batch("SAVEPOINT review_reuse_admission")?;
    if record_method(connection, guard_home, REVIEW_METHOD, &Args(evidence)).is_err() {
        connection.execute_batch("ROLLBACK TO review_reuse_admission")?;
    }
    connection.execute_batch("RELEASE review_reuse_admission")?;
    Ok(())
}

#[cfg(test)]
#[path = "hook_review_reuse_completion_tests.rs"]
mod tests;
