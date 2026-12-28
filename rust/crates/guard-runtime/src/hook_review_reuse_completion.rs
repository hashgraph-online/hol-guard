//! Complete an ordinary daemon review retry in the store's write transaction.

use guard_command::hook_responses::Object;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_native_review_consume::{
    matching_block, past_spend_deadline, settle, unix_millis, unspent_allow,
};
use crate::hook_direct::saved_decision::{consume::reuse_response, render_approval};
use crate::hook_review_pause_op::PauseContinuation;
use crate::native_admitted_call::{accepted, record_method, REVIEW_METHOD};

pub(crate) const METHOD: &str = "complete_native_review_reuse";
pub(crate) const SELECTION_METHOD: &str = "select_and_complete_native_review";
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

/// A peer that predates this selection sees an ordinary peek. Only a
/// resident that understands the nested request can turn it into a spend.
pub(crate) fn selection_args(
    offered: &Map<String, Value>,
) -> StoreResult<Option<Map<String, Value>>> {
    let args = Args(offered);
    // Reject conflicting intent before selecting a write transaction. With
    // no plan the ordinary settlement path would otherwise ignore inspection.
    if args.raw("inspection_verdict").is_some() {
        args.object("inspection_verdict")?;
        if !args.flag("select_without_spend")?
            || args.raw("pause_plan").is_none()
            || args.raw("terminal_selection").is_some()
            || args.flag("select_expired_retry")?
            || args.flag("spend")?
            || !args.flag("peek")?
            || args.raw("spend_before_ms").is_some()
        {
            return Err(INVALID);
        }
        return Ok(None);
    }
    let Some(selection) = args.opt_object("terminal_selection")? else {
        return Ok(None);
    };
    if args.flag("spend")?
        || !args.flag("peek")?
        || args.raw("spend_before_ms").is_some()
        || args.flag("select_without_spend")?
        || args.flag("select_expired_retry")?
    {
        return Err(INVALID);
    }
    args.raw("pause_plan").ok_or(INVALID)?;
    let review = selection.get("terminal_review").ok_or(INVALID)?;
    let mut selected = offered.clone();
    selected.remove("terminal_selection");
    selected.insert(
        "render_containment".into(),
        json!(Args(selection).flag("render_containment")?),
    );
    selected.insert("terminal_review".into(), review.clone());
    selected.insert("spend".into(), json!(true));
    selected.insert("peek".into(), json!(false));
    if let Some(bound) = selection.get("spend_before_ms") {
        selected.insert("spend_before_ms".into(), bound.clone());
    }
    Ok(Some(selected))
}

/// An ordinary review with no matching decision takes no write lock.
pub(crate) fn read_only_selection(
    connection: &Connection,
    args: &Args<'_>,
) -> StoreResult<Option<Value>> {
    let plan = selection_plan(args)?;
    if past_spend_deadline(args)? {
        return Ok(Some(selection_reply("expired", Value::Null)));
    }
    let preferred = plan.action(true);
    if preferred != "reuse" {
        return Ok(Some(selection_reply(preferred, Value::Null)));
    }
    if matching_block(connection, args)? == true || unspent_allow(connection, args)? == true {
        return Ok(None);
    }
    no_grant_reply(args, plan.action(false)).map(Some)
}

/// The store holds its write lock here. Re-read the decision before taking
/// it, in case another retry spent the approval after the read-only preview.
pub(crate) fn complete_selection(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
) -> StoreResult<Value> {
    let plan = selection_plan(args)?;
    // The preflight only requests a write when this continuation selects reuse.
    if plan.action(true) != "reuse" {
        return Err(INVALID);
    }
    // If taking the write lock outlasted the deadline, settle peeks at the
    // approval instead. An unspent allow still gives the hook a pending reply.
    let completion = settle_with_clock(connection, guard_home, args, unix_millis)?;
    let has_reuse = !completion["reuse"].is_null();
    let action = if !has_reuse && past_spend_deadline(args)? {
        "expired"
    } else {
        plan.action(has_reuse)
    };
    if has_reuse {
        Ok(selection_reply(action, completion))
    } else {
        no_grant_reply(args, action)
    }
}

// A competing retry may have taken the grant while we waited for the
// writer. Both paths must return the same receipt without another lookup.
fn no_grant_reply(args: &Args<'_>, action: &str) -> StoreResult<Value> {
    let mut reply = selection_reply(action, Value::Null);
    if action == "containment" && args.flag("render_containment")? {
        let review = args.object("terminal_review")?;
        let verdict = Args(review).object("verdict")?;
        reply["response"] = Value::Object(crate::hook_review_pause_op::containment_response(
            args.str("harness")?,
            verdict,
        ));
    }
    Ok(reply)
}

fn selection_plan(args: &Args<'_>) -> StoreResult<PauseContinuation> {
    if !args.flag("spend")? || args.flag("peek")? {
        return Err(INVALID);
    }
    PauseContinuation::deserialize(args.raw("pause_plan").ok_or(INVALID)?).map_err(|_| INVALID)
}

/// Inspect without claiming an allow or recording an accepted call. Only a
/// matching block can supply a reuse response on this read-only path.
pub(crate) fn inspect_selection(
    args: &Args<'_>,
    plan: &PauseContinuation,
    verdict: &Object,
    reuse: &Value,
) -> StoreResult<Value> {
    if !reuse.is_null() && reuse != "blocked" {
        return Err(INVALID);
    }
    let action = plan.action(!reuse.is_null());
    let mut reply = selection_reply(action, Value::Null);
    match action {
        "reuse" => {
            reply["reuse"] = json!("blocked");
            reply["response"] = render_reuse(args.str("harness")?, verdict, "blocked")?;
        }
        "containment" => {
            reply["response"] = Value::Object(crate::hook_review_pause_op::containment_response(
                args.str("harness")?,
                verdict,
            ));
        }
        _ => {}
    }
    Ok(reply)
}

fn render_reuse(harness: &str, verdict: &Object, outcome: &str) -> StoreResult<Value> {
    reuse_response(harness, verdict, outcome, |harness, verdict, status| {
        Some(render_approval(harness, verdict, status))
    })
    .ok_or(INVALID)
}

fn selection_reply(action: &str, completion: Value) -> Value {
    json!({"action": action, "reuse": completion["reuse"], "response": completion["response"]})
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
    settle_with_clock(connection, guard_home, args, clock)
}

fn settle_with_clock(
    connection: &Connection,
    guard_home: &str,
    args: &Args<'_>,
    clock: impl FnOnce() -> i64,
) -> StoreResult<Value> {
    let input = TerminalReview::deserialize(args.raw("terminal_review").ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    let harness = args.str("harness")?;
    let deadline = args
        .raw("spend_before_ms")
        .map(|_| args.int("spend_before_ms"))
        .transpose()?;

    #[cfg(unix)]
    let staged = crate::shell_receipt::staged_mark();
    connection.execute_batch("SAVEPOINT review_reuse_completion")?;
    let reuse = settle(connection, args)?;
    let response = match reuse.as_str() {
        Some(outcome @ ("allowed" | "blocked")) => render_reuse(harness, &input.verdict, outcome)?,
        Some("pending") => crate::hook_review_pause_op::pending_response(args)?,
        None if reuse.is_null() => Value::Null,
        _ => return Err(INVALID),
    };

    if accepted(response.get("approval_reuse_status")) {
        record_accepted(connection, guard_home, harness, args.str("now")?, input)?;
        if deadline.is_some_and(|bound| clock() >= bound) {
            connection.execute_batch(
                "ROLLBACK TO review_reuse_completion; RELEASE review_reuse_completion",
            )?;
            #[cfg(unix)]
            crate::shell_receipt::discard_since(staged);
            let deny = crate::hook_review_pause_op::pending_response(args)?;
            return Ok(json!({"reuse": "pending", "response": deny}));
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
    #[cfg(unix)]
    let staged = crate::shell_receipt::staged_mark();
    connection.execute_batch("SAVEPOINT review_reuse_admission")?;
    if record_method(connection, guard_home, REVIEW_METHOD, &Args(evidence)).is_err() {
        connection.execute_batch("ROLLBACK TO review_reuse_admission")?;
        #[cfg(unix)]
        crate::shell_receipt::discard_since(staged);
    }
    connection.execute_batch("RELEASE review_reuse_admission")?;
    Ok(())
}

#[cfg(test)]
#[path = "hook_review_reuse_completion_tests.rs"]
mod tests;
