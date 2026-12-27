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

fn bind(args: &Map<String, Value>, ask: &Ask) -> Step<Map<String, Value>> {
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
