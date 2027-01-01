//! Settle an accepted edge while retaining the original decision across callbacks.
//! A callback can return its own result but cannot pick the next operation.

use crate::resident_query_driver::{emit, receive};
use crate::{resident_hook_handoff, transition_hook_observation};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

#[path = "worker_admission.rs"]
mod admission;
#[path = "worker_cli.rs"]
mod cli;
#[path = "worker_contained.rs"]
mod contained;
#[path = "worker_direct.rs"]
mod direct;
#[path = "worker_workspace_directory.rs"]
mod directory;
#[path = "worker_dispatch.rs"]
mod dispatch;
#[path = "worker_early.rs"]
mod early;
#[path = "worker_envelope.rs"]
mod envelope;
#[path = "worker_raw.rs"]
mod raw;
#[path = "worker_reply.rs"]
mod response;
#[path = "worker_retry.rs"]
mod retry;
#[path = "worker_review_store.rs"]
mod review_store;
#[path = "worker_survivors.rs"]
mod survivors;

pub(crate) const FEATURE: &str = "worker-delivery-v41";
pub(crate) const COMMAND: &str = "worker-delivery";
const INVALID: &str = "native_hook_edge_invalid_response";
const LIMIT: usize = 8 * 1024 * 1024;

struct Session<R, W> {
    input: R,
    output: W,
    receipt_recorded: bool,
}

fn complete_response(answer: &mut Value, edge: &Value) -> Result<(), String> {
    if let Some(transition) = edge
        .get("transition_hook_observation")
        .filter(|v| v.is_object())
    {
        answer
            .as_object_mut()
            .ok_or(INVALID)?
            .remove(transition_hook_observation::RESPONSE_FIELD);
        transition_hook_observation::attach(answer, Some(transition));
    }
    Ok(())
}

impl<R: BufRead, W: Write> Session<R, W> {
    fn call(&mut self, request: Value) -> Result<Value, String> {
        let direct = request["op"] == "direct";
        let answer_only = request["answer_only"] == true;
        let edge = request["op"] == "edge";
        let approval = request["op"] == "approval";
        emit(&mut self.output, json!({"request":request}), LIMIT)?;
        let mut reply = receive(&mut self.input, LIMIT)?;
        if direct {
            if let Some(inputs) = reply.get("direct") {
                let decision = self.direct(inputs, answer_only)?;
                emit(&mut self.output, json!({"selected":decision}), LIMIT)?;
                reply = receive(&mut self.input, LIMIT)?;
            }
        }
        if edge {
            if let Some(facts) = reply.get("raw") {
                let decision = self.raw(facts)?;
                emit(&mut self.output, json!({"selected":decision}), LIMIT)?;
                reply = receive(&mut self.input, LIMIT)?;
            }
        }
        if approval {
            if let Some(facts) = reply.get("selection") {
                let selected = self
                    .select(facts)
                    .unwrap_or_else(|_| json!({"invalid":true}));
                emit(&mut self.output, json!({"selected":selected}), LIMIT)?;
                reply = receive(&mut self.input, LIMIT)?;
            }
        }
        if reply["ok"] != true {
            return Err(INVALID.into());
        }
        Ok(reply)
    }

    fn select(&mut self, facts: &Value) -> Result<Value, String> {
        review_store::select(facts, |request| self.call(request))
    }

    fn receipt(&mut self) -> Result<(), String> {
        if !self.receipt_recorded {
            self.call(json!({"op":"receipt"}))?;
            self.receipt_recorded = true;
        }
        Ok(())
    }

    fn settle(&mut self, facts: &Value) -> Result<Value, String> {
        let edge = &facts["edge"];
        let flag = |key: &str| facts[key].as_bool().ok_or(INVALID);
        let event = edge["event_name"].as_str().ok_or(INVALID)?;
        let rows = crate::hook_direct_evidence::worker();
        let row = rows.get(event).unwrap_or(&rows["*"]);
        let operation = row["completion"][usize::from(flag("accepted")?)]
            .as_str()
            .ok_or(INVALID)?;
        let steps = row["immediate"][usize::from(flag("uncertain")?)]
            [usize::from(flag("deferred")?)][usize::from(flag("combined")?)]
        .as_array()
        .ok_or(INVALID)?;
        let has = |name: &str| steps.iter().any(|step| step == name);
        if has("receipt") {
            self.receipt()?;
        }
        if has("post") {
            let receipt_recorded = self.receipt_recorded || has("hold_receipt");
            let activity_recorded = edge["activity_recorded"] == true;
            let discovered = edge["post_tool_discovery_recorded"] == true;
            let writers = crate::hook_direct_evidence::worker_post(
                flag("accepted")? && !receipt_recorded,
                !activity_recorded,
                discovered,
            );
            // A negotiated frame is sent even when both records already exist.
            // Only an explicit missing writer permits a split. Never retry a write.
            let reply = self.call(json!({
                "op":"post","receipt_recorded":receipt_recorded,
                "activity_recorded":activity_recorded,"discovery_recorded":discovered,
                "write":!writers.is_empty()
            }))?;
            if reply["submitted"] == false {
                for writer in writers.iter().skip(1) {
                    match *writer {
                        "receipt" => self.receipt()?,
                        "activity" => {
                            self.call(json!({"op":"post_activity","event":event}))?;
                        }
                        _ => return Err(INVALID.into()),
                    }
                }
            }
        }
        let mut answer = edge["harness_response"].clone();
        let mut reviewed = false;
        let mut recorded = edge["activity_recorded"] == true;
        if operation == "invalid" {
            return Ok(json!({"reason_code":INVALID}));
        }
        if operation == "review" {
            let route = match edge.get("worker_handoff") {
                None | Some(Value::Null) => {
                    let recording = flag("recording")?;
                    let selected =
                        resident_hook_handoff::route(edge, recording, flag("workspace")?);
                    if flag("expired")?
                        && !(recording
                            && edge["recording_only_response"] == true
                            && selected == "rendered")
                    {
                        if has("flush_on_failure") {
                            self.receipt()?;
                        }
                        return Ok(json!({"reason_code":INVALID}));
                    }
                    selected
                }
                Some(stamp) => stamp.as_str().ok_or(INVALID)?,
            };
            let plan = resident_hook_handoff::delivery_plan();
            let handoff = &plan["handoffs"][route];
            let reply = match handoff["call"].as_str() {
                Some(op @ ("approval" | "exact")) => self.call(json!({"op":op}))?,
                None => Value::Null,
                _ => return Err(INVALID.into()),
            };
            let failure = &reply["failure"];
            let callback = &reply["response"];
            let terminal = &handoff["delivery"][usize::from(!failure.is_null())]
                [usize::from(!callback.is_null())];
            if let Some(outage) = terminal.get("outage") {
                if has("flush_on_failure") {
                    self.receipt()?;
                }
                let mut result = outage.clone();
                if let Some(code) = failure.as_str() {
                    result["reason_code"] = json!(code);
                }
                return Ok(result);
            }
            let path = terminal["path"].as_array().ok_or(INVALID)?;
            let mut selected = match path.first().and_then(Value::as_str) {
                Some("edge") => edge,
                Some("callback") => callback,
                _ => return Err(INVALID.into()),
            };
            for key in path.iter().skip(1) {
                selected = &selected[key.as_str().ok_or(INVALID)?];
            }
            answer = selected.clone();
            reviewed = terminal["reviewed"] == true;
            recorded = terminal["recorded"][usize::from(recorded)] == true;
        }
        if !answer.is_object() {
            if has("flush_on_failure") {
                self.receipt()?;
            }
            return Ok(json!({"reason_code":INVALID}));
        }
        complete_response(&mut answer, edge)?;
        if has("activity") {
            self.call(json!({"op":"activity","response":answer,"recorded":recorded,"receipt_recorded":self.receipt_recorded}))?;
        }
        let mut result = json!({"response":answer,"reviewed":reviewed});
        if reviewed && facts["admission"].is_object() {
            result["routes"] = crate::hook_review_admission_plan::final_routes(
                &facts["admission"],
                edge["harness"].as_str().ok_or(INVALID)?,
                &answer,
                None,
            );
        }
        if has("stage_activity") {
            result["activity_recorded"] = json!(recorded);
        }
        Ok(result)
    }
}

pub(crate) fn run(mut input: impl BufRead, output: impl Write) -> Result<(), String> {
    let mut facts = receive(&mut input, LIMIT)?;
    let mut session = Session {
        input,
        output,
        receipt_recorded: facts["edge"]["receipt_recorded"] == true,
    };
    let result = match facts.get("selection") {
        Some(request) => session.select(request)?,
        None if facts.get("witness").is_some() => {
            let witness = &facts["witness"];
            if crate::native_admitted_call::accepted(witness.get("status")) {
                crate::hook_review_admission_plan::record_routes(&witness["routes"], |route| {
                    session.call(json!({"op":"record","route":route}))
                })?;
            }
            json!({"finished":true})
        }
        None if facts.get("finalize_claim").is_some() => {
            crate::hook_review_pause_op::handoff::finalize_claim(
                &facts["finalize_claim"],
                |request| session.call(request),
            )?
        }
        None if facts.get("retry_review").is_some() => {
            session.retry_review(&facts["retry_review"])?
        }
        None if facts.get("quarantine").is_some() => {
            session.reconcile_launches(&facts["quarantine"])?
        }
        None if facts.get("outage").is_some() => {
            crate::hook_render_op::unavailable_event::worker_outage(&mut facts, |request| {
                session.call(request)
            })?
        }
        None if facts.get("check_direct").is_some() => json!({"valid":response::direct(
            &facts["check_direct"], &facts, &crate::hook_direct::request_plan()
        )}),
        None if facts.get("contained").is_some() => session.contained(&facts["contained"])?,
        None if facts.get("library").is_some() => session.library(&facts["library"])?,
        None if facts.get("cli_failure").is_some() => session.cli_failure(&facts["cli_failure"])?,
        None if facts.get("cli").is_some() => session.cli(&facts["cli"])?,
        None if facts.get("raw").is_some() => session.raw(&facts["raw"])?,
        None if facts.get("envelope").is_some() => envelope::build(&facts["envelope"])?,
        None if facts.get("direct").is_some() => session.direct(&facts["direct"], false)?,
        None if facts.get("inspect").is_some() => response::inspect(&facts["inspect"]),
        None if facts.get("event").is_some() => session.dispatch(&facts)?,
        None => session.settle(&facts)?,
    };
    emit(&mut session.output, json!({"result":result}), LIMIT)
}
