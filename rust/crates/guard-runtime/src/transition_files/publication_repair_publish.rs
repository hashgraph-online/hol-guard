//! Bind the inverse to the authenticated generation and consume the grant once.
use serde_json::{json, Map, Value};

use super::inspect::decode;
use super::publication::{self, Call};
use super::publication_io::write_private;
use super::{publication_receipt, publication_repair_plan, repair_claims, Ask, Fault, Step};

const INVALID: Fault = Fault::Transition("authority_repair_authorization_invalid");

pub(super) fn dispatch(args: &Map<String, Value>, ask: &Ask, apply_manifest: bool) -> Value {
    let mut events = Vec::new();
    let result = if apply_manifest {
        apply(args, ask, &mut events)
    } else {
        prepare(args, ask, &mut events)
    };
    match result {
        Ok(value) => json!({"ok": true, "events": events, "value": value}),
        Err(fault) => json!({"error": fault.to_json(), "events": events}),
    }
}

fn prepare(args: &Map<String, Value>, ask: &Ask, events: &mut Vec<Value>) -> Step<Value> {
    let (checked, receipt) = publication_repair_plan::checked_before(
        args,
        ask,
        "generation_changed",
        publication_receipt::load,
    )?;
    ask.budget.forward()?;
    ask.budget.hook()?;
    let claim = Call {
        args,
        budget: &ask.budget,
        events: Vec::new(),
    };
    let subject = checked["subject"].as_str().ok_or(INVALID)?;
    repair_claims::publish_once(&claim, Some(subject))?;

    let fields = json!({
        "home": args["home"], "config": args["config"],
        "operation_id": args["owner_operation_id"],
        "before_config": receipt["config"], "after_config": receipt["config"],
        "before_manifest": null, "after_manifest": receipt["manifest"],
        "before_receipt": receipt["receipt"], "after_receipt": receipt["receipt"],
        "key_created": false, "repair_plan": checked["payload"],
        "repair_publication_monotonic": args["publication"],
    });
    let mut inverse = Call {
        args: fields.as_object().ok_or(INVALID)?,
        budget: &ask.budget,
        events: Vec::new(),
    };
    let result = publication::prepare(&mut inverse);
    *events = inverse.events;
    result.map(|_| {
        let mut answer = receipt;
        answer["native_manifest_apply"] = Value::Bool(true);
        answer
    })
}

fn apply(args: &Map<String, Value>, ask: &Ask, events: &mut Vec<Value>) -> Step<Value> {
    let (checked, receipt) = publication_repair_plan::checked_before(
        args,
        ask,
        "generation_changed",
        publication_receipt::load,
    )?;
    let fields = json!({
        "home": args["home"], "config": args["config"],
        "operation_id": args["owner_operation_id"], "repair_plan": checked["payload"],
        "config_bytes": receipt["config"], "manifest_bytes": receipt["manifest"],
        "receipt_bytes": receipt["receipt"], "publication_monotonic": args["publication"],
    });
    publication::assert_repair(&mut Call {
        args: fields.as_object().ok_or(INVALID)?,
        budget: &ask.budget,
        events: Vec::new(),
    })?;
    let change = args["change"].as_object().ok_or(INVALID)?;
    let manifest = super::change_path(change)?;
    let bytes = decode(receipt.get("manifest"))?.ok_or(INVALID)?;
    let subject = checked["subject"].as_str().ok_or(INVALID)?;
    ask.budget.forward()?;
    ask.budget.hook()?;
    repair_claims::claim_manifest_write(
        &Call {
            args,
            budget: &ask.budget,
            events: Vec::new(),
        },
        subject,
    )?;
    write_private(&manifest, &bytes, events)?;
    Ok(Value::Null)
}
