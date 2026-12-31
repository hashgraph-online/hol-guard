//! Bind a comparison executable to an unapproved forward repair plan.

use std::path::Path;

use serde_json::{json, Map, Value};

use super::publication::Call;
use super::publication_pin_executable::{alive, deadline_of, pin, Expect};
use super::publication_repair_files::{add, artifact};
use super::publication_repair_plan::payload;
use super::{compare, Ask, Fault, Step};

const INVALID: Fault = Fault::Transition("authority_repair_plan_invalid");
const BOUND: Fault = Fault::Transition("authority_repair_native_binding_already_prepared");
const BINDING: Fault = Fault::Transition("authority_repair_native_binding_invalid");

pub(crate) fn bind_repair_verification(args: &Map<String, Value>) -> Result<Value, String> {
    let ask = Ask::parse(args).map_err(str::to_owned)?;
    Ok(match bind(args, &ask) {
        Ok(payload) => json!({"payload": payload}),
        Err(fault) => json!({"artifact_error": fault.to_json()}),
    })
}

/// Compare the approved plan in a single read-only call. Only the observation
/// step can request a proof generation, and only after publication.
pub(crate) fn compare_repair(args: &Map<String, Value>) -> Result<Value, String> {
    let ask = Ask::parse(args).map_err(str::to_owned)?;
    Ok(match compare_approved(args, &ask) {
        Ok(answer) => answer,
        Err(fault) => json!({"artifact_error": fault.to_json()}),
    })
}

pub(super) fn compare_approved(args: &Map<String, Value>, ask: &Ask) -> Step<Value> {
    let stage = args.get("stage").and_then(Value::as_str);
    let generation = match stage {
        Some("before") => "before",
        Some("after" | "observe") => "after",
        _ => return Err(Fault::Transition("generation_invalid")),
    };
    let mut call = Call {
        args,
        budget: &ask.budget,
        events: Vec::new(),
    };
    let deadline = deadline_of(&call)?;
    ask.budget.hook()?;
    let plan = super::publication_repair_plan::plan(&mut call)?;
    if args.get("approved_subject") != Some(&plan["subject"]) {
        return Err(Fault::Transition("authority_repair_authorization_invalid"));
    }
    let payload = plan["payload"].as_object().ok_or(INVALID)?;
    let changes = files(payload)?;
    super::checked(changes)?;
    compare(changes, generation, false, ask)?;
    ask.budget.hook()?;
    alive(deadline)?;
    if stage != Some("observe") {
        return Ok(json!({"compared": generation}));
    }
    let request = json!({
        "kind": "repair", "subject": plan["subject"],
        "bound": payload.contains_key("native_runtime") && payload.contains_key("verification_workspace"),
    });
    let proof = super::publication_artifact_generation::generation_op(&mut Call {
        args: request.as_object().ok_or(INVALID)?,
        budget: &ask.budget,
        events: Vec::new(),
    })?;
    Ok(json!({"compared": generation, "artifact_generation": proof}))
}

pub(super) fn bind(args: &Map<String, Value>, ask: &Ask) -> Step<Map<String, Value>> {
    let call = Call {
        args,
        budget: &ask.budget,
        events: Vec::new(),
    };
    let deadline = deadline_of(&call)?;
    let plan = args.get("plan").and_then(Value::as_object).ok_or(INVALID)?;
    if ["native_runtime", "verification_workspace"]
        .iter()
        .any(|key| plan.get(*key).is_some_and(|value| !value.is_null()))
    {
        return Err(BOUND);
    }
    let unbound = payload(plan)?;
    let unbound_files = files(&unbound)?;
    compare(unbound_files, "before", false, ask)?;

    let native = args
        .get("native_runtime")
        .and_then(Value::as_object)
        .ok_or(BINDING)?;
    let path = native.get("path").and_then(Value::as_str).ok_or(BINDING)?;
    let executable = pin(
        &call,
        Path::new(path),
        deadline,
        &Expect {
            identity: Some(native),
            sha256: None,
        },
    )?;
    let dependency = artifact(executable.as_object().ok_or(BINDING)?, None)?;

    let mut bound_files = unbound_files
        .iter()
        .map(|file| file.as_object().cloned().ok_or(INVALID))
        .collect::<Step<Vec<_>>>()?;
    add(&mut bound_files, dependency, None)?;
    let mut bound = plan.clone();
    bound.insert("files".to_owned(), json!(bound_files));
    bound.insert("native_runtime".to_owned(), Value::Object(native.clone()));
    bound.insert(
        "verification_workspace".to_owned(),
        args.get("verification_workspace").cloned().ok_or(BINDING)?,
    );
    let bound = payload(&bound)?;
    // Recheck the complete bound plan, including the verifier just pinned.
    compare(files(&bound)?, "before", false, ask)?;
    alive(deadline)?;
    Ok(bound)
}

fn files(plan: &Map<String, Value>) -> Step<&[Value]> {
    plan.get("files")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or(INVALID)
}
