//! Reinstall the active managed hooks selected by the repair scan.

use serde_json::{json, Map, Value};

use super::kimi::expand_user;
use super::managed_install::{run, within};
use super::managed_install_target::{stopped, Owned, INVALID};
use super::{describe, managed_store, path_text, route, skills_scan, Ctx};
use crate::runner_authority_op::{KindResult, ERR_INVALID};

pub(super) fn reinstall(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let candidates = fields
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or(ERR_INVALID)?;
    let candidates = candidates
        .iter()
        .map(|candidate| {
            let harness = candidate["harness"].as_str().ok_or(ERR_INVALID)?;
            Ok((harness, candidate))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut repaired = Vec::new();
    let mut failed = Vec::new();
    for (harness, candidate) in candidates {
        if repair_one(ctx, fields, candidate, harness).is_ok() {
            repaired.push(harness);
        } else {
            failed.push(harness);
        }
    }
    Ok(json!({"reinstalled": repaired, "failed": failed}))
}

fn workspace(value: &Value) -> Option<&str> {
    value.as_str().filter(|path| !path.is_empty())
}

fn repair_one(
    ctx: &Ctx,
    fields: &Map<String, Value>,
    candidate: &Value,
    harness: &str,
) -> Owned<()> {
    let spec = describe::resolve(harness).ok_or(INVALID)?;
    let mut context = ctx.clone();
    let requested_workspace = workspace(&candidate["workspace"]);
    context.workspace = requested_workspace.map(|path| ctx.resolved(&expand_user(ctx, path)));
    let mut request = candidate["facts"].as_object().cloned().ok_or(INVALID)?;
    for key in [
        "source",
        "now",
        "actor",
        "owner",
        "client_pid",
        "thread",
        "process_identity",
        "deadline_ms",
        "held_dirs",
    ] {
        if let Some(value) = fields.get(key) {
            request.insert(key.to_owned(), value.clone());
        }
    }
    let mut target = json!({"harness": spec.harness});
    if spec.harness == "cursor" {
        let surface = route(spec, "install_surface", &context, &Map::new()).map_err(stopped)?;
        target["surface"] = surface["surface"].clone();
    }
    request.insert("command".to_owned(), json!("install"));
    request.insert("targets".to_owned(), json!([target]));
    request.insert("workspace".to_owned(), candidate["workspace"].clone());
    let target = context.guard_home.join("managed");
    within(&context, &request, &target, |owner| {
        let latest = managed_store::managed_install(&context.guard_home, harness)
            .map_err(stopped)?
            .ok_or(INVALID)?;
        if latest["active"].as_bool() != Some(true)
            || workspace(&latest["workspace"]) != requested_workspace
        {
            return Err(INVALID);
        }
        run(&context, &request, owner)?;
        Ok(())
    })?;
    if let Some(workspace) = &context.workspace {
        request.insert("workspace_dir".to_owned(), json!(path_text(workspace)));
        let _ = skills_scan::dispatch(&context, &request);
    }
    Ok(())
}
