//! Bind every store operation to the validated review before it leaves the
//! worker. The host retains the live workspace, receipt and payload handles.
use super::{response, INVALID};
use crate::hook_review_pause_op::selection;
use serde_json::{json, Value};

pub(super) fn select(
    facts: &Value,
    mut call: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let (selection, binding) =
        if facts["deliver"] != true && facts["inputs"].get("evidence").is_none() {
            let mut selection = facts.clone();
            let binding = &facts["binding"];
            let bound = binding["identity"].is_string()
                && binding["launch_target"]
                    .as_str()
                    .is_some_and(|v| !v.is_empty());
            selection["bound"] = json!(bound);
            selection["effect"] = json!(bound && facts["effect"] == true);
            (selection, binding.clone())
        } else if let Some(pair) = response::review(facts) {
            pair
        } else {
            return Ok(
                json!({"disposition":"invalid_binding","reuse":null,"response":null,"late":true}),
            );
        };
    selection::select(&selection, |mut request| {
        // Keep the checked binding here. No callback has to carry identity,
        // grant or queue fields forward to a later operation.
        match request["op"].as_str() {
            Some("command_block") => request["command"] = binding["command"].clone(),
            Some("saved_decision") => {
                request["args"] = json!({
                    "token": binding["token"], "artifact_id": binding["artifact_id"]
                })
            }
            Some("package") => request["review_reason"] = binding["package_review_reason"].clone(),
            Some("enqueue") => {
                request["args"] = json!({
                    "exact_token": binding["token"], "once_only_reason": binding["once_only_reason"],
                    "review_binding": binding["identity"], "connector_candidate": binding["connector_candidate"],
                    "silent": null, "respond": {"native_review": {}}
                });
                // The stored row may include unrelated private payloads. Only
                // request the presentation fields understood by this worker.
                request["approval"] = json!(["approval_url", "request_id", "approval_center_url"]);
                request["setup"] = json!(["setup_reason", "verdict_fields"]);
            }
            Some("measure") => bind(&mut request["step"], &binding, &selection)?,
            _ => bind(&mut request, &binding, &selection)?,
        }
        call(request)
    })
}

fn bind(step: &mut Value, binding: &Value, selection: &Value) -> Result<(), String> {
    let claimed = step["op"] == "claimed";
    if !claimed && step["op"] != "effect" && step["op"] != "legacy" {
        return Ok(());
    }
    let mut args = json!({
        "harness":selection["harness"], "artifact_id":binding["artifact_id"],
        "artifact_name":binding["tool_name"], "launch_target":binding["launch_target"]
    });
    if claimed {
        args["identity"] = json!(binding["identity"].as_str().ok_or(INVALID)?);
        args["claim_saved_approval"] = selection["claim"].clone();
        args["artifact_hash"] = binding["identity"].clone();
        if !step["spend_before_ms"].is_null() {
            args["spend_before_ms"] = step["spend_before_ms"].take();
        }
        step["method"] = if step["plan"].is_null() {
            json!("settle_claimed_native_review")
        } else {
            args["pause_plan"] = step["plan"].take();
            json!("select_claimed_native_review")
        };
    } else {
        args.as_object_mut()
            .ok_or(INVALID)?
            .append(step["args"].as_object_mut().ok_or(INVALID)?);
        args["artifact_hash"] = binding["identity"].clone();
        if matches!(step["attach"].as_str(), Some("terminal" | "complete"))
            && !binding["spend_before_ms"].is_null()
        {
            if step["attach"] == "terminal" {
                args["terminal_selection"]["spend_before_ms"] = binding["spend_before_ms"].clone();
            } else {
                args["spend_before_ms"] = binding["spend_before_ms"].clone();
            }
        }
    }
    step["args"] = args;
    Ok(())
}
