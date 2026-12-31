//! Keep the fresh scan, target selection and receipt lifecycle in one process.
//! The host answers only for process-local install facts and receipt delivery.

use std::io::{BufRead, Read, Write};

use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Map, Value};

use super::{
    absolute, controller::Controller, invalid, plan::preflight, progress::Progress, PlanRequest,
    MAX_REQUEST_BYTES,
};

pub(crate) const COMMAND: &str = "hook-removal-driver";
pub(crate) const FEATURE: &str = "native-hook-removal-driver-v1";
const OUTPUT_LIMIT: usize = 4 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    plan: PlanRequest,
    guard_home: String,
    dry_run: bool,
    start: Option<preflight::Start>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Install {
    resident_receipts: bool,
    resident_home: String,
    context: Map<String, Value>,
    facts: Map<String, Value>,
}

fn read<T: DeserializeOwned>(input: &mut impl BufRead) -> Result<T, String> {
    let mut frame = Vec::new();
    input
        .take(MAX_REQUEST_BYTES + 1)
        .read_until(b'\n', &mut frame)
        .map_err(|_| invalid())?;
    if frame.len() as u64 > MAX_REQUEST_BYTES || !frame.ends_with(b"\n") {
        return Err(invalid());
    }
    serde_json::from_slice(&frame).map_err(|_| invalid())
}

fn send(output: &mut impl Write, message: Value) -> Result<(), String> {
    let frame = serde_json::to_vec(&message).map_err(|_| invalid())?;
    if frame.len() >= OUTPUT_LIMIT {
        return Err(invalid());
    }
    output
        .write_all(&frame)
        .and_then(|()| output.write_all(b"\n"))
        .and_then(|()| output.flush())
        .map_err(|_| invalid())
}

pub(crate) fn run(mut input: impl BufRead, mut output: impl Write) -> Result<(), String> {
    let request: Begin = read(&mut input)?;
    absolute(&request.guard_home)?;
    if request.dry_run == request.start.is_some() {
        return Err(invalid());
    }
    let mut ticket = preflight::answer(&request.plan, request.dry_run, request.start.as_ref())?;
    if ticket.get("report").is_some() {
        return send(&mut output, ticket);
    }
    if request.dry_run {
        return Err(invalid());
    }
    let workflow = Progress::decode(ticket["workflow"].clone())?;
    let targets: Vec<_> = workflow.initial_harnesses()?.collect();
    ticket["home"] = json!(request.plan.home);
    ticket["workspace"] = json!(request.plan.workspace);
    ticket["guard_home"] = json!(request.guard_home);
    let recovery: Controller = serde_json::from_value(ticket.clone()).map_err(|_| invalid())?;
    send(&mut output, json!({"targets": targets, "recovery": ticket}))?;
    let mut install: Install = read(&mut input)?;
    for field in ["home", "workspace", "guard_home"] {
        install
            .context
            .insert(field.to_owned(), ticket[field].clone());
    }
    ticket["transport"] = json!({
        "context": install.context,
        "resident_home": install.resident_home,
        "facts": install.facts,
        "compact_receipt": true,
    });
    let operation = if install.resident_receipts {
        "run-workflow"
    } else {
        "run-workflow-local"
    };
    let controller: Controller = serde_json::from_value(ticket).map_err(|_| invalid())?;
    // Failure after dispatch permits receipt reads only, even if the first
    // target never answered. Never retry against the other installation.
    let mut answer = controller
        .answer(operation)
        .or_else(|_| recovery.answer("recover-workflow"))?;
    let report = answer["report"].take();
    if report.get("outcome_unconfirmed").and_then(Value::as_bool) == Some(true) {
        return send(&mut output, json!({"report": report}));
    }
    send(&mut output, json!({"delivery": report}))?;
    if read::<Value>(&mut input)? != json!({"received": true}) {
        return Err(invalid());
    }
    // Failure to retire a receipt cannot invalidate a delivered report.
    if let Some(binding) = answer["acknowledgement"].as_str() {
        let _ = recovery.acknowledge(binding);
    }
    send(&mut output, json!({"report": {"delivered": true}}))
}
