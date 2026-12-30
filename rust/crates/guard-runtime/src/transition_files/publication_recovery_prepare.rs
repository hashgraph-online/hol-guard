//! Prepare a fresh review without granting publication authority.
use serde_json::{json, Map, Value};

use super::publication::Call;
use super::{
    publication_inspect_runtime, publication_inverse_prepare, publication_repair_binding,
    publication_repair_prepare, publication_repair_request, Ask, Fault, Step, ERR_INVALID,
};

fn operation_id() -> Result<String, String> {
    let mut id = crate::guard_store_outbox_append::uuid4_hex().map_err(|_| ERR_INVALID)?;
    for index in [20, 16, 12, 8] {
        id.insert(index, '-');
    }
    Ok(id)
}

pub(crate) fn prepare_recovery(op: &str, fields: &Map<String, Value>) -> Result<Value, String> {
    if fields.contains_key("op") || fields.contains_key("operation_id") {
        return Err(ERR_INVALID.into());
    }
    let ask = Ask::parse(fields)?;
    let id = operation_id()?;
    let mut args = fields.clone();
    args.insert("operation_id".into(), json!(id));
    let mut call = Call {
        args: &args,
        budget: &ask.budget,
        events: Vec::new(),
    };
    // Never forward a caller-selected publication operation to the dispatcher.
    let (result, pointer) = match op {
        "prepare_repair" => (
            publication_repair_prepare::prepare(&mut call),
            "/payload/operation_id",
        ),
        "prepare_inverse" => (
            publication_inverse_prepare::prepare(&mut call),
            "/operation_id",
        ),
        _ => return Err(ERR_INVALID.into()),
    };
    if !call.events.is_empty() {
        return Err(ERR_INVALID.into());
    }
    match result {
        Ok(plan) if plan.pointer(pointer).and_then(Value::as_str) == Some(&id) => {
            Ok(json!({"plan": plan, "operation_id": id}))
        }
        Ok(_) => Err(ERR_INVALID.into()),
        Err(fault) => Ok(json!({"artifact_error": fault.to_json()})),
    }
}

/// Capture one review under one deadline. Never inspect a different resident
/// merely because the invoking process still has an earlier runtime selected.
pub(crate) fn prepare_review(op: &str, fields: &Map<String, Value>) -> Result<Value, String> {
    let ask = Ask::parse(fields)?;
    let id = operation_id()?;
    let mut args = Map::new();
    for key in ["home", "config", "context", "spec", "package_roots"] {
        args.insert(key.into(), fields.get(key).ok_or(ERR_INVALID)?.clone());
    }
    if let Some(launch) = fields.get("owner_launch") {
        args.insert("owner_launch".into(), launch.clone());
    }
    args.insert("operation_id".into(), json!(id));
    let mut call = Call {
        args: &args,
        budget: &ask.budget,
        events: Vec::new(),
    };
    let result = capture(op, fields, &mut call, &ask);
    if !call.events.is_empty() {
        return Err(ERR_INVALID.into());
    }
    match result {
        Ok(plan) if plan["operation_id"] == id => Ok(json!({"plan": plan, "operation_id": id})),
        Ok(_) => Err(ERR_INVALID.into()),
        Err(fault) => Ok(json!({"artifact_error": fault.to_json()})),
    }
}

fn capture(op: &str, fields: &Map<String, Value>, call: &mut Call<'_>, ask: &Ask) -> Step<Value> {
    const INVALID: Fault = Fault::Transition("native_transition_invalid");
    const CHANGED: Fault = Fault::Transition("native_runtime_generation_changed");
    let (mut fresh, owner) = match op {
        "review_inverse" => publication_inverse_prepare::prepare_with_owner(call)?,
        "review_repair" => publication_repair_prepare::prepare_with_owner(call)?,
        _ => return Err(INVALID),
    };
    let expected = owner.as_object().ok_or(CHANGED)?;
    let facts = fields
        .get("inspection")
        .and_then(Value::as_object)
        .ok_or(INVALID)?;
    let mut inspection = Map::new();
    for key in [
        "mode",
        "binary_override",
        "bundled",
        "distribution",
        "package_version",
        "checker",
        "base_prefix",
    ] {
        inspection.insert(key.into(), facts.get(key).ok_or(INVALID)?.clone());
    }
    inspection.insert("package_roots".into(), fields["package_roots"].clone());
    // Inspect a bundled owner against its manifest even in force mode.
    // Both modes must match the verified launch stamp exactly.
    if expected.get("bundled") == Some(&Value::Bool(true)) {
        inspection.insert("mode".into(), json!("auto"));
    }
    let remaining = || -> Step<Value> {
        ask.budget.hook()?;
        ask.budget.inverse()?;
        let deadline = ask.budget.hook.ok_or(INVALID)?;
        let end = ask
            .budget
            .inverse
            .map_or(deadline, |inverse| inverse.min(deadline));
        Ok(json!(end
            .saturating_duration_since(std::time::Instant::now())
            .as_secs_f64()))
    };
    inspection.insert("now".into(), json!(0.0));
    inspection.insert("deadline".into(), remaining()?);
    let inspected = publication_inspect_runtime::inspect_op(&mut Call {
        args: &inspection,
        budget: &ask.budget,
        events: Vec::new(),
    })?;
    let native = &inspected["identity"];
    for key in ["path", "size", "sha256"] {
        if expected.get(key) != Some(&native[key]) {
            return Err(CHANGED);
        }
    }
    let workspace = fields.get("verification_workspace").ok_or(INVALID)?;
    let binding = json!({"native_runtime": native, "verification_workspace": workspace});
    let payload = if op == "review_inverse" {
        let mut plan =
            publication_repair_request::bind_inverse(call, call.args.clone(), fresh, &binding)?;
        plan["payload"].take()
    } else {
        let args = json!({
            "plan": {
                "home": fresh["guard_home"], "config": fresh["config"],
                "operation_id": call.args["operation_id"],
                "files": fresh["files"].take(), "change": fresh["change"].take(),
            },
            "native_runtime": native, "verification_workspace": workspace,
            "now": 0.0, "deadline": remaining()?, "package_roots": fields["package_roots"],
        });
        Value::Object(publication_repair_binding::bind(
            args.as_object().ok_or(INVALID)?,
            ask,
        )?)
    };
    ask.budget.hook()?;
    ask.budget.inverse()?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codex_hook_authority_record::ask;

    #[test]
    fn fresh_canonical_review_ids() {
        let id = operation_id().unwrap();
        assert!(super::super::publication_repair_plan::canonical_uuid(&id));
        assert_eq!(&id[14..15], "4");
        assert!("89ab".contains(&id[19..20]));
        assert_ne!(id, operation_id().unwrap());
    }

    #[test]
    fn preparation_cannot_select_writes_or_reuse_an_identity() {
        let home = tempfile::tempdir().unwrap();
        for op in ["prepare_repair", "prepare_inverse"] {
            let request = json!({"schema": "codex-hook-authority-record.v1", "op": op,
                "payload": {
                    "home": home.path(),
                    "launch": {"home_is_current": false, "runtime_guard_home": home.path(),
                        "workspace_explicit": false, "long_timeout": 85},
                    "context": {"home": home.path(), "user_home": home.path(),
                        "guard_home": home.path(), "cwd": home.path(),
                        "caller": {"frozen": false, "executable": "/py", "executable_resolved": "/py",
                            "cli_executable": "/py", "package_root": "/opt/guard/site", "version": "0.0.0",
                            "native_runtime": {"path": "/g/hol-guard-runtime",
                                "features": ["codex-hook-bridge-v1"]}}}
                }});
            for (key, value) in [
                ("op", "publication_commit".to_owned()),
                ("operation_id", operation_id().unwrap()),
            ] {
                let mut forged = request.clone();
                forged["payload"][key] = json!(value);
                assert!(ask(forged).is_err());
            }
            let refused = ask(request).unwrap();
            assert!(refused["artifact_error"].is_object());
            assert!(refused.get("plan").is_none());
            assert_eq!(home.path().read_dir().unwrap().count(), 0);
        }
    }
}
