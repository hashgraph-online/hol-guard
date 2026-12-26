//! The existing files that a fresh install would change, including files the
//! adapter did not name in its recorded manifest.

use std::path::Path;

use serde_json::{json, Map, Value};

use super::describe::{resolve, Install};
use super::managed_install_target::plan_fields;
use super::{
    cursor_apply, guard_shim, install_apply, path_text, route, shims_apply, Ctx, Failure, Spec,
    Step,
};
use crate::hook_launch_scan::MANIFEST_MAX_PATHS;

pub(super) fn paths(ctx: &Ctx, request: &Map<String, Value>) -> Step<Value> {
    let harness = request.get("harness").and_then(Value::as_str);
    let paths = harness.map_or_else(Vec::new, |name| artifact_paths(name, ctx, request));
    Ok(json!({"paths": paths}))
}

pub(super) fn artifact_paths(
    harness: &str,
    ctx: &Ctx,
    request: &Map<String, Value>,
) -> Vec<String> {
    let files = resolve(harness)
        .and_then(|spec| installed_plan(spec, ctx, request).ok())
        .unwrap_or_default();
    changed_existing_paths(&files)
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn changed_existing_paths(files: &[Value]) -> Vec<&str> {
    files
        .iter()
        .filter(|change| !change["after"].is_null() && change["after"] != change["before"])
        .filter_map(|change| change["path"].as_str())
        .filter(|path| Path::new(path).is_file())
        .take(MANIFEST_MAX_PATHS)
        .collect()
}

fn files(answer: &Value) -> Step<Vec<Value>> {
    answer["files"].as_array().cloned().ok_or(Failure::Invalid)
}

fn payloads(answer: &Value) -> Step<Vec<Value>> {
    install_apply::payloads(answer)?.ok_or(Failure::Invalid)
}

fn identity(ctx: &Ctx, path: &str) -> Step<Value> {
    shims_apply::identity_dependency(ctx, path)?.map_err(Failure::Integrity)
}

fn confirmed(files: Vec<Value>, request: &Map<String, Value>) -> Step<Vec<Value>> {
    let mut compare = request
        .get("transition")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    compare.insert("op".into(), json!("compare"));
    compare.insert("files".into(), json!(files));
    compare.insert("generation".into(), json!("before"));
    compare.insert("inverse".into(), json!(false));
    let answer =
        crate::transition_files::dispatch(&Value::Object(compare)).map_err(|_| Failure::Invalid)?;
    if answer["ok"].as_bool() != Some(true) {
        return Err(Failure::Invalid);
    }
    Ok(files)
}

fn installed_plan(spec: &Spec, ctx: &Ctx, request: &Map<String, Value>) -> Step<Vec<Value>> {
    let name = spec.harness;
    match name {
        "codex" => return files(&route(spec, "prepare_install", ctx, request)?),
        "cursor" => {
            let answer = cursor_apply::prepare(spec, ctx, request)?;
            let mut planned = answer["identity"]
                .as_array()
                .ok_or(Failure::Invalid)?
                .iter()
                .map(|path| identity(ctx, path.as_str().ok_or(Failure::Invalid)?))
                .collect::<Step<Vec<_>>>()?;
            planned.extend(payloads(&answer)?);
            return confirmed(planned, request);
        }
        "cline" | "hermes" => return Ok(Vec::new()),
        _ if spec.install == Install::Delegated => return Ok(Vec::new()),
        _ => (),
    }
    let mut fields = plan_fields(spec, ctx, request, None)?;
    fields.insert("harness".into(), json!(name));
    let shim = guard_shim::prepare(ctx, &fields)?;
    let mut planned = payloads(&shim)?;
    if spec.install == Install::Shim {
        return Ok(planned);
    }
    fields.insert("shim".into(), shim["manifest"].clone());
    if name == "copilot" {
        fields.insert("create_key".into(), json!(false));
        let detected = route(spec, "install_detection", ctx, &fields)?;
        fields.insert("digest".into(), detected["digest"].clone());
        let key = ctx.guard_home.join("managed").join("adapter-state.key");
        let config = payloads(&route(spec, "prepare_install", ctx, &fields)?)?;
        let mut unique = vec![identity(ctx, &path_text(&key))?];
        for change in config.into_iter().chain(planned) {
            match unique.iter().find(|known| known["path"] == change["path"]) {
                Some(known) if *known != change => return Err(Failure::Invalid),
                Some(_) => (),
                None => unique.push(change),
            }
        }
        return confirmed(unique, request);
    }
    planned.extend(payloads(&route(spec, "prepare_install", ctx, &fields)?)?);
    Ok(planned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scan_only_adds_existing_files_whose_contents_the_plan_changes() {
        let home = tempfile::tempdir().unwrap();
        let active = home.path().join("settings.json");
        let preserved = home.path().join("backup.json");
        let absent = home.path().join("new.json");
        std::fs::write(&active, "{}").unwrap();
        std::fs::write(&preserved, "{}").unwrap();
        let plan = [
            json!({"path": active, "before": "old", "after": "new"}),
            json!({"path": preserved, "before": "old", "after": "old"}),
            json!({"path": absent, "before": null, "after": "new"}),
        ];
        assert_eq!(changed_existing_paths(&plan), [active.to_str().unwrap()]);
    }
}
