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

    // Older clients require the full receipt. New clients only need a
    // comparison identity for the authenticated inverse, never its bytes.
    // A bound receipt also promises a combined plan, owner and claim check.
    // Older residents ignore the new option and send the three snapshots.
    let compact = if args.get("bound_receipt") == Some(&Value::Bool(true))
        || args.get("compact_receipt") == Some(&Value::Bool(true))
    {
        Some(publication::repair_identity(
            &receipt["config"],
            &receipt["manifest"],
            &receipt["receipt"],
        )?)
    } else {
        None
    };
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
        let mut answer = match compact {
            Some(identity) => json!({"repair_identity": identity}),
            None => receipt,
        };
        answer["native_manifest_apply"] = Value::Bool(true);
        answer
    })
}

/// Compare under the same claim and journal identity on both sides of the
/// file reads. This operation has no write effects. An older resident returns
/// only the claim acknowledgement and needs a separate comparison.
pub(super) fn compare_bound(args: &Map<String, Value>, ask: &Ask) -> Value {
    let result = (|| -> Step<Value> {
        let mut call = Call {
            args,
            budget: &ask.budget,
            events: Vec::new(),
        };
        let until = super::publication_pin_executable::deadline_of(&call)?;
        check_bound(&mut call)?;
        let answer = super::publication_repair_binding::compare_approved(args, ask)?;
        check_bound(&mut call)?;
        ask.budget.forward()?;
        ask.budget.hook()?;
        super::publication_pin_executable::alive(until)?;
        Ok(answer)
    })();
    match result {
        Ok(value) => json!({"ok": true, "events": [], "value": value}),
        Err(fault) => json!({"error": fault.to_json(), "events": []}),
    }
}

/// Derive the journal payload and approval subject from the same plan.
pub(super) fn check_bound(call: &mut Call<'_>) -> Step<Value> {
    let checked = publication_repair_plan::plan(call)?;
    let args = call.args;
    let fields = json!({
        "home": call.text("home")?,
        "config": call.text("config")?,
        "operation_id": call.text("current_owner_operation_id")?,
        "repair_plan": checked["payload"],
        "repair_identity": call.text("repair_identity")?,
        "publication_monotonic": args.get("publication").ok_or(INVALID)?,
    });
    publication::assert_repair(&mut Call {
        args: fields.as_object().ok_or(INVALID)?,
        budget: call.budget,
        events: Vec::new(),
    })?;
    if checked.get("subject") != args.get("subject")
        || !args.get("publication").is_some_and(Value::is_number)
        || !args.get("current_owner_pid").is_some_and(Value::is_u64)
        || !args
            .get("current_authority_home")
            .is_some_and(Value::is_string)
        || !args.get("authority_home").is_some_and(Value::is_string)
    {
        return Err(INVALID);
    }
    repair_claims::check(call)?;
    Ok(Value::Bool(true))
}

fn legacy_write(path: &std::path::Path, payload: &Value) -> Value {
    json!({"path": path, "payload": payload, "mode": 0o600, "private": true})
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
