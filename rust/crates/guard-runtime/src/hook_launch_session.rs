//! Drive a single headless launch review. The caller retains the detection,
//! queue rows, daemon connection and receipt data. Only the resident can
//! authorize resumption and the result must match the original request order.
use crate::hook_launch_approval::{dispatch, outage};
use crate::resident_query_driver::{emit, receive};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(crate) const FEATURE: &str = "launch-review-session-v1";
pub(crate) const COMMAND: &str = "launch-review-session";
const LIMIT: usize = 4 * 1024 * 1024;
const INVALID: &str = "launch_review_invalid";

fn refusal(ids: &Value, notify: bool) -> Value {
    let mut answer = outage();
    let pending: Vec<_> = ids
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|id| !id.trim().is_empty())
        .collect();
    answer["patch"]["approval_wait"]["pending_request_ids"] = json!(pending);
    if !notify {
        answer["operation"] = Value::Null;
    }
    answer
}

fn valid(request: &Value, answer: &Value) -> bool {
    // Some earlier residents omit the optional snapshot hint.
    dispatch(request).is_ok_and(|mut expected| {
        if answer.get("snapshot").is_none() {
            if let Some(fields) = expected.as_object_mut() {
                fields.remove("snapshot");
            }
        }
        expected == *answer
    })
}

fn drive(
    args: Value,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let harness = args["harness"].as_str().ok_or(INVALID)?;
    let daemon = call(json!({"op":"daemon","session":{
        "harness":harness,"surface":"cli","workspace":args["workspace"],
        "client_name":"hol-guard","client_title":"HOL Guard CLI","client_version":args["version"],
        "capabilities":["approval-resolution","receipt-view"]},
        "operation":{"operation_type":"run","harness":harness,
            "metadata":{"command":format!("hol-guard run {harness}")},"open_key":null}}))?;
    let remote = daemon["queued"] == true;
    if !remote {
        if daemon["unavailable"] != true {
            return Err(INVALID.into());
        }
        call(json!({"op":"local"}))?;
    }
    let queue = call(json!({"op":"deliver","remote":remote}))?;
    let ids = &queue["request_ids"];
    let mut request = json!({"request_ids":ids,"complete":queue["complete"],"json":args["json"],
        "tier":args["tier"],"center_url":args["center_url"]});
    let plan = call(json!({"op":"authority","request":request}))?;
    if !valid(&request, &plan) {
        return Ok(refusal(ids, false));
    }
    if plan["wait"] != true {
        return Ok(plan);
    }
    let result = call(json!({"op":"wait","request_ids":plan["request_ids"]}))?;
    if !result.is_object() {
        return Ok(refusal(ids, false));
    }
    request["result"] = result;
    let mut settled = call(json!({"op":"authority","request":request}))?;
    if !valid(&request, &settled) {
        return Ok(refusal(ids, remote));
    }
    settled["attach_wait"] = Value::Bool(true);
    if !remote {
        settled["operation"] = Value::Null;
    }
    Ok(settled)
}

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let args = receive(&mut input, LIMIT)?;
    let answer = drive(args, |step| {
        emit(&mut output, json!({"request":step}), LIMIT)?;
        receive(&mut input, LIMIT)?
            .get("value")
            .cloned()
            .ok_or_else(|| INVALID.to_owned())
    })?;
    emit(&mut output, json!({"result":answer}), LIMIT)
}
