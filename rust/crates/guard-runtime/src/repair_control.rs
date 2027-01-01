//! Select the repair transaction and advance it once. Credentials, owners and
//! publication handles never cross the wire. A lost reply ends the session.
use crate::resident_query_driver::{emit, receive};
use crate::transition_files::publication_request_policy::{
    repair_route, OWNER_SECONDS, REPAIR_SECONDS, SURFACES,
};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(crate) const COMMAND: &str = "repair-control";
pub(crate) const FEATURE: &str = "repair-control-v1";
const LIMIT: usize = 64 * 1024;
const INVALID: &str = "authority_repair_request_arguments_invalid";
const DEADLINE: &str = "authority_repair_deadline_invalid";

fn drive(
    args: &Value,
    mut ask: impl FnMut(Value) -> Result<Value, String>,
) -> Result<Value, String> {
    let seconds = match &args["deadline"] {
        Value::Null => f64::from(REPAIR_SECONDS),
        value => value.as_f64().ok_or(DEADLINE)? - args["epoch"].as_f64().ok_or(DEADLINE)?,
    };
    if !(seconds > 0.0 && seconds <= f64::from(REPAIR_SECONDS)) {
        return Err(DEADLINE.into());
    }
    for key in ["$restore", "$request", "$preview", "$digest"] {
        args[key].as_bool().ok_or(INVALID)?;
    }
    let mode = repair_route(args);
    let preview = match mode {
        "capture" | "preview" => true,
        "direct" | "replay" => false,
        reason => return Err(reason.into()),
    };
    let target = ask(json!({"op":"target","seconds":seconds}))?;
    if target["harness"] != "codex" {
        return Err("authority_repair_codex_only".into());
    }
    if !SURFACES
        .iter()
        .any(|surface| json!(surface) == target["surface"])
    {
        return Err("authority_repair_hooks_only".into());
    }
    let inverse = matches!(mode, "capture" | "replay")
        && ask(json!({"op":"pending"}))?["pending"]
            .as_bool()
            .ok_or(INVALID)?;
    if inverse || !preview {
        ask(json!({"op":"own","inverse":inverse,"seconds":OWNER_SECONDS}))?;
    }
    let bound = ask(json!({"op":"inspect","inverse":inverse}))?;
    if bound["pending"] != inverse {
        return Err("authority_repair_publication_pending".into());
    }
    let plan = ask(json!({"op":if mode=="replay" {"load"} else {"prepare"}, "inverse":inverse}))?;
    if mode == "replay" && !plan["requested"].is_null() && plan["requested"] != plan["workspace"] {
        return Err("authority_repair_request_context_invalid".into());
    }
    if preview {
        if mode == "capture" {
            ask(json!({"op":"capture"}))?;
        }
        return Ok(json!({"status":"prepared","verified":false,"dry_run":true}));
    }
    // Publication and verification stay together so a broken control pipe
    // cannot strand a published change between those callbacks.
    let proof = ask(json!({"op":"apply","inverse":inverse}))?;
    let digest = proof["sha256"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(INVALID)?;
    Ok(
        json!({"status":"verified","verified":true,"recovery_required":false,"native_runtime_sha256":digest}),
    )
}

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let args = receive(&mut input, LIMIT)?;
    let result = drive(&args, |request| {
        emit(&mut output, json!({"request":request}), LIMIT)?;
        let reply = receive(&mut input, LIMIT)?;
        if !reply.is_object() {
            return Err(INVALID.into());
        }
        Ok(reply)
    })
    .unwrap_or_else(|reason| json!({"error":reason}));
    emit(&mut output, json!({"result":result}), LIMIT)
}
