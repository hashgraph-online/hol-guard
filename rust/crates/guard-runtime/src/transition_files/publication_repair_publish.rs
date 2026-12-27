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

    let mut fields = inverse_fields(args, &checked, &receipt);
    fields["home"] = args["home"].clone();
    fields["operation_id"] = args["owner_operation_id"].clone();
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

fn legacy_write(path: &std::path::Path, payload: &Value) -> Value {
    json!({"path": path, "payload": payload, "mode": 0o600, "private": true})
}

// Bind both legacy calls to the same fields the native planner emits.
// Only values named in the template can vary between publications.
pub(super) fn legacy_templates() -> Value {
    let args = Map::from_iter([
        ("config".into(), json!("$config_path")),
        ("publication".into(), json!("$publication")),
    ]);
    let receipt = json!({"manifest": "$manifest", "config": "$config", "receipt": "$receipt"});
    json!({
        "prepare": inverse_fields(&args, &json!({"payload": "$plan"}), &receipt),
        "write": legacy_write(std::path::Path::new("$manifest_path"), &receipt["manifest"]),
    })
}

fn inverse_fields(args: &Map<String, Value>, checked: &Value, receipt: &Value) -> Value {
    json!({
        "config": args["config"],
        "before_config": receipt["config"], "after_config": receipt["config"],
        "before_manifest": null, "after_manifest": receipt["manifest"],
        "before_receipt": receipt["receipt"], "after_receipt": receipt["receipt"],
        "key_created": false, "repair_plan": checked["payload"],
        "repair_publication_monotonic": args["publication"],
    })
}

/// The earlier resident owns the claim and journal. Return arguments for
/// one step only, authenticating the generation again before the write.
pub(crate) fn plan_legacy_repair(op: &str, args: &Map<String, Value>) -> Result<Value, String> {
    let ask = Ask::parse(args).map_err(str::to_owned)?;
    Ok(match legacy_step(op, args, &ask) {
        Ok(answer) => answer,
        Err(fault) => json!({"artifact_error": fault.to_json()}),
    })
}

fn legacy_step(op: &str, args: &Map<String, Value>, ask: &Ask) -> Step<Value> {
    let (checked, receipt) = publication_repair_plan::checked_before(
        args,
        ask,
        "generation_changed",
        publication_receipt::load,
    )?;
    if args.get("subject").and_then(Value::as_str)
        != Some(checked["subject"].as_str().ok_or(INVALID)?)
        || !args
            .get("publication")
            .and_then(Value::as_f64)
            .is_some_and(|t| t.is_finite() && t >= 0.0)
    {
        return Err(INVALID);
    }
    ask.budget.forward()?;
    ask.budget.hook()?;
    match op {
        "plan_repair_inverse" => Ok(json!({"prepare": inverse_fields(args, &checked, &receipt)})),
        "plan_repair_write" => {
            let pending = args
                .get("pending")
                .and_then(Value::as_object)
                .ok_or(INVALID)?;
            if ["manifest", "config", "receipt"]
                .iter()
                .any(|key| pending.get(*key) != Some(&receipt[*key]))
            {
                return Err(Fault::Transition("generation_changed"));
            }
            let manifest = super::change_path(args["change"].as_object().ok_or(INVALID)?)?;
            Ok(json!({"write": legacy_write(&manifest, &receipt["manifest"])}))
        }
        _ => Err(INVALID),
    }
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
