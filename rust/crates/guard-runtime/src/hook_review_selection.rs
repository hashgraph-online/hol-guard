//! A preview may already have spent a grant. Never resubmit a terminal call.
use super::{handoff, PauseContinuation};
use serde_json::{json, Value};

const INVALID: &str = "native_hook_review_pause_unavailable";

pub(super) fn valid_reuse(value: &Value) -> Result<(), String> {
    if value.is_null() || matches!(value.as_str(), Some("allowed" | "blocked" | "pending")) {
        Ok(())
    } else {
        Err(INVALID.into())
    }
}

pub(crate) fn select(
    facts: &Value,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    // Check the command before consulting any saved grant or spending a
    // retry. A block remains final even if the read exhausted the budget.
    let mut checked;
    let facts = if facts["deliver"] == true {
        if facts["finish"] != true || !facts["only"].is_null() {
            return Err(INVALID.into());
        }
        let block = call(json!({"op":"command_block"}))?;
        match block.get("response") {
            Some(response @ Value::Object(_)) => {
                return Ok(json!({"disposition":"exact_command_block","reuse":null,
                    "response":response,"late":true}));
            }
            Some(Value::Null) => {}
            _ => return Err(INVALID.into()),
        }
        let saved = call(json!({"op":"saved_decision"}))?;
        let expired = facts["expired"].as_bool().ok_or(INVALID)?;
        let lookup_expired = saved["expired"].as_bool().ok_or(INVALID)?;
        checked = facts.clone();
        checked["inputs"].as_object_mut().ok_or(INVALID)?.insert(
            "saved_decision".to_owned(),
            json!(saved["answered"].as_bool().ok_or(INVALID)?),
        );
        // The original spend cutoff is immutable. A slow lookup can only
        // narrow this request to inspection, never renew the cutoff.
        checked["expired"] = json!(expired || lookup_expired);
        &checked
    } else {
        facts
    };
    let choice = choose(facts, &mut call)?;
    if facts["finish"] == true {
        let harness = facts["harness"].as_str().ok_or(INVALID)?;
        let result = finish(choice, harness, &mut call)?;
        if facts["deliver"] == true {
            return deliver(result, facts, &mut call);
        }
        return Ok(result);
    }
    if facts["only"].is_null() && choice["late"] == false {
        call(json!({"op":"deadline"}))?;
    }
    Ok(choice)
}

/// A terminal reply has already been rendered and admitted by the store.
/// Older peers supply a scalar outcome. Render that outcome without making
/// another resident request, and never turn a lost spend into a queue call.
fn finish(
    mut choice: Value,
    harness: &str,
    call: &mut impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    use crate::hook_direct::saved_decision::{consume::reuse_response, render_approval};
    if choice["response"].is_object() || choice["expired"] == true || choice["lost"] == true {
        return Ok(choice);
    }
    let pair = json!([choice["disposition"], choice["reuse"]]);
    let routes = handoff::dispatch(&super::reuse_delivery());
    let operation = routes
        .as_array()
        .ok_or(INVALID)?
        .iter()
        .find(|row| row[0] == pair)
        .and_then(|row| row[1].as_str())
        .ok_or(INVALID)?;
    match operation {
        "kept_for_retry" => {
            choice["response"] = Value::Object(
                guard_command::hook_responses::fail_closed::kept_for_retry(harness)?,
            );
        }
        "review_reuse" | "containment" => {
            let answer = call(json!({"op":"verdict"}))?;
            let verdict = answer["verdict"].as_object().ok_or(INVALID)?;
            if operation == "containment" {
                choice["response"] = Value::Object(super::containment_response(harness, verdict));
            } else {
                let outcome = choice["reuse"].as_str().ok_or(INVALID)?;
                let response =
                    reuse_response(harness, verdict, outcome, |name, decision, status| {
                        Some(render_approval(name, decision, status))
                    })
                    .ok_or(INVALID)?;
                choice["response"] = response;
                choice["operation"] = json!("admit");
            }
        }
        "package_then_queue" => {
            // The host retains the package key and response. A missing reply
            // is ambiguous and must never cause another settlement or queue.
            if choice["late"] != true {
                call(json!({"op":"deadline"}))?;
            }
            let package = call(json!({"op":"package"}))?;
            match package["answered"].as_bool().ok_or(INVALID)? {
                true => {
                    choice["operation"] = json!("package");
                    choice["disposition"] = json!("package_response");
                }
                false => choice["operation"] = json!("queue"),
            }
        }
        "custom" | "saved" | "queue" => choice["operation"] = json!(operation),
        _ => return Err(INVALID.into()),
    }
    Ok(choice)
}

// Finish on the existing selection pipe. Neither a missing acknowledgement
// nor a malformed answer may cause a second store mutation.
fn deliver(
    mut choice: Value,
    facts: &Value,
    call: &mut impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    if choice["expired"] == true || choice["lost"] == true {
        return Ok(choice);
    }
    // A completed package wait can itself return the registry timeout notice.
    if choice["late"] != true && choice["operation"] != "package" {
        call(json!({"op":"deadline"}))?;
    }
    let response = match choice["operation"].as_str() {
        None if choice["response"].is_object() => return Ok(choice),
        Some("queue") => {
            let row = call(json!({"op":"enqueue"}))?;
            queued_response(facts["harness"].as_str().ok_or(INVALID)?, &row, call)?
        }
        Some(source @ ("admit" | "saved" | "custom" | "package")) => {
            let mut reply = call(json!({
                "op":"selected","source":source,
                "response":choice["response"]
            }))?;
            crate::hook_review_admission_plan::record_pause(
                facts,
                &choice["disposition"],
                &reply,
                call,
            )?;
            reply["response"].take()
        }
        _ => return Err(INVALID.into()),
    };
    if !response.is_object() {
        return Err(INVALID.into());
    }
    choice["response"] = response;
    Ok(choice)
}

fn queued_response(
    harness: &str,
    row: &Value,
    call: &mut impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    use crate::hook_decision_review_response::paused_review;
    use guard_command::hook_responses::fail_closed::review_queue_failed;
    use guard_contracts::PausedReviewInputsV1;
    if !row["queued"].as_bool().ok_or(INVALID)? {
        return Ok(Value::Object(review_queue_failed(harness)?));
    }
    if row["response"].is_object() {
        return Ok(row["response"].clone());
    }
    // Older stores return just a row. Bind presentation text to its stamp,
    // never importing a decision, a URL or other fields from the connector.
    let mut original = call(json!({"op":"verdict"}))?;
    let verdict = original["verdict"].as_object_mut().ok_or(INVALID)?;
    let setup = &row["setup"];
    if let Some(text) = setup["setup_reason"].as_str() {
        if setup
            .get("verdict_fields")
            .is_none_or(|stamp| stamp == &json!({"reason":text}))
        {
            verdict.insert("reason".into(), json!(text));
        }
    }
    let approval = row["approval"].as_object().ok_or(INVALID)?;
    if row["expired"].as_bool().ok_or(INVALID)? {
        let url = approval.get("approval_url").and_then(Value::as_str);
        return Ok(Value::Object(
            crate::hook_render_op::unavailable_event::verdict_response(harness, verdict, url)?,
        ));
    }
    Ok(Value::Object(
        paused_review(&PausedReviewInputsV1 {
            harness: harness.to_owned(),
            guard_home: row["home"].as_str().ok_or(INVALID)?.to_owned(),
            verdict: std::mem::take(verdict),
            approval: Some(approval.clone()),
        })
        .response,
    ))
}

// Retry only a method rejection. A failed or malformed spend may have
// consumed the grant, so it cannot fall through to a fresh review.
fn scalar(
    facts: &Value,
    spend: bool,
    peek: bool,
    confirm: bool,
    call: &mut impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let failed = if confirm {
        json!({"lost":true})
    } else {
        json!({"reuse":null})
    };
    if facts["bound"] != true {
        return Ok(failed);
    }
    let mut args = json!({"spend":spend});
    if !spend && peek {
        args["peek"] = json!(true);
    }
    if spend && !facts["spend_before_ms"].is_null() {
        args["spend_before_ms"] = json!(facts["spend_before_ms"].as_i64().ok_or(INVALID)?);
    }
    let mut step = json!({"op":"legacy","method":"settle_native_review_reuse","args":args,"attach":"scalar","bounded":false});
    if facts["effect"] == true {
        step["op"] = json!("effect");
    }
    let mut reply = call(step.clone())?;
    if step["op"] == "effect" && reply["failed"] == true && reply["unknown"] == true {
        step["op"] = json!("legacy");
        reply = call(step)?;
    }
    match reply.get("value") {
        Some(value) if reply["failed"] != true && valid_reuse(value).is_ok() => {
            Ok(json!({"reuse":value}))
        }
        Some(_) if peek && reply["failed"] != true => Err(INVALID.into()),
        _ => Ok(failed),
    }
}

fn choose(
    facts: &Value,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    if facts["only"] == "scalar" {
        return scalar(
            facts,
            facts["claim"] == true,
            facts["peek"] == true,
            facts["confirm"] == true,
            &mut call,
        );
    }
    if let Some(mode) = facts["only"].as_str() {
        return super::preview::drive(facts, mode, &mut call);
    }
    let flag = |key: &str| facts[key].as_bool().ok_or(INVALID);
    let inputs = PauseContinuation::from_wire(&facts["inputs"]).map_err(|_| INVALID)?;
    let route = handoff::pause(flag("claim")?, flag("claimed")?, flag("expired")?);
    let preview =
        super::preview::drive(facts, route["preview"].as_str().ok_or(INVALID)?, &mut call)?;
    if preview["lost"] == true {
        return Ok(preview);
    }
    let result = |action: &str, reuse: &Value, response: &Value, late: bool| {
        json!({
            "disposition":action,"reuse":reuse,"response":response,"late":late
        })
    };
    let empty = |late| result(inputs.action(false), &Value::Null, &Value::Null, late);
    let mut hint = preview["reuse"].clone();
    if preview["missing"] == true {
        if flag("claimed")? {
            return Err(INVALID.into());
        }
        hint = scalar(facts, false, true, false, &mut call)?["reuse"].clone();
    }
    valid_reuse(&hint)?;
    let action = inputs.action(!hint.is_null());
    if preview["selected"] == true && preview["action"] == "expired" {
        return Ok(json!({"expired":true}));
    }
    if preview.get("action").is_some_and(|v| v != action)
        || (!preview["fallback"].is_null() && preview["fallback"] != inputs.action(false))
    {
        return Err(INVALID.into());
    }
    if preview["selected"] == true {
        let key = hint.as_str().unwrap_or(action);
        let late = route["late"]
            .as_array()
            .ok_or(INVALID)?
            .iter()
            .any(|v| v == key);
        return Ok(result(action, &hint, &preview["response"], late));
    }
    let step = handoff::resume(&json!({
        "preview":route["preview"],"action":action,"hint":hint,
        "$inspected":preview["inspected"],"$terminal":preview["terminal"]
    }));
    match step {
        "retry" => {
            let harness = facts["harness"]
                .as_str()
                .filter(|v| !v.is_empty())
                .ok_or(INVALID)?;
            let response = guard_command::hook_responses::fail_closed::kept_for_retry(harness)?;
            return Ok(result(action, &hint, &Value::Object(response), true));
        }
        "late_selection" => return Ok(empty(true)),
        "selection" => return Ok(empty(false)),
        "deliver" => return Ok(result(action, &hint, &Value::Null, false)),
        "complete" => {
            let completion = super::preview::drive(facts, "complete", &mut call)?;
            if completion["lost"] == true {
                return Ok(completion);
            }
            if completion["not_sent"] != true {
                let reuse = completion.get("reuse").ok_or(INVALID)?;
                valid_reuse(reuse)?;
                return Ok(if reuse.is_null() {
                    empty(false)
                } else {
                    result(action, reuse, &completion["response"], true)
                });
            }
        }
        "settle" => {}
        _ => return Err(INVALID.into()),
    }
    call(json!({"op":"deadline"}))?;
    let spend = route["spend"].as_bool().ok_or(INVALID)?;
    let settled = scalar(
        facts,
        spend,
        route["peek"].as_bool().ok_or(INVALID)?,
        spend,
        &mut call,
    )?;
    if settled["lost"] == true {
        return Ok(settled);
    }
    let reuse = settled.get("reuse").ok_or(INVALID)?;
    valid_reuse(reuse)?;
    Ok(if reuse.is_null() {
        empty(false)
    } else {
        result(action, reuse, &Value::Null, true)
    })
}
