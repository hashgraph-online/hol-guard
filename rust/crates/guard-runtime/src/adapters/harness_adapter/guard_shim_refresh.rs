//! Find and refresh existing launchers using the managed installation owner.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};

use super::{describe::SPECS, files, guard_shim, standalone_install, Ctx, Failure};
use crate::harness_shim_refresh::dispatch;
use crate::runner_authority_op::{KindResult, ERR_INVALID};
use crate::transition_files::remove_no_follow;

pub(super) fn refresh(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let workspaces = fields
        .get("workspaces")
        .and_then(Value::as_object)
        .ok_or(ERR_INVALID)?;
    let directory = ctx.absolute(&ctx.guard_home.join("bin"));
    let mut refreshed = Vec::new();
    let mut unchanged = Vec::new();
    let mut errors = Vec::new();
    let names = match entries(&directory) {
        Ok(names) => names,
        Err(error) => {
            return Ok(json!({"refreshed": [], "unchanged": [], "errors": [error.to_string()]}))
        }
    };
    let adapters: Vec<Value> = SPECS
        .iter()
        .map(|spec| {
            let launcher = if spec.launcher_name.is_empty() {
                spec.harness
            } else {
                spec.launcher_name
            };
            json!([spec.harness, launcher, spec.legacy_launchers()])
        })
        .collect();
    let plan = dispatch(&json!({"op": "plan", "entries": names, "adapters": adapters}))?;
    for step in plan["steps"].as_array().ok_or(ERR_INVALID)? {
        let name = step["name"].as_str().ok_or(ERR_INVALID)?;
        let path = directory.join(format!("guard-{name}"));
        match step["action"].as_str() {
            Some("unknown") => unchanged.push(name),
            Some("drop_legacy") => {
                drop_legacy(ctx, &path, name, &mut errors);
                refreshed.push(name);
            }
            Some("check") => match refresh_one(ctx, fields, workspaces, &path, step) {
                Ok(true) => {
                    if step["legacy"] == true {
                        drop_legacy(ctx, &path, name, &mut errors);
                    }
                    refreshed.push(name);
                }
                Ok(false) => unchanged.push(name),
                Err(error) => errors.push(format!("{name}: {error}")),
            },
            _ => return Err(ERR_INVALID),
        }
    }
    Ok(json!({"refreshed": refreshed, "unchanged": unchanged, "errors": errors}))
}

fn entries(directory: &Path) -> io::Result<Vec<String>> {
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    fs::read_dir(directory)?
        .filter_map(|entry| match entry {
            Ok(entry) if entry.path().is_file() => {
                Some(Ok(entry.file_name().to_string_lossy().into_owned()))
            }
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect()
}

fn drop_legacy(ctx: &Ctx, path: &Path, name: &str, errors: &mut Vec<String>) {
    for path in [
        path.to_owned(),
        path.with_file_name(format!("guard-{name}.cmd")),
    ] {
        let removed = files::output_path(ctx, &path)
            .map_err(failure_text)
            .and_then(|target| remove_no_follow(&target).map_err(|error| error.to_string()));
        if let Err(error) = removed {
            errors.push(format!("{name}: legacy unlink failed: {error}"));
        }
    }
}

fn refresh_one(
    ctx: &Ctx,
    fields: &Map<String, Value>,
    workspaces: &Map<String, Value>,
    path: &Path,
    step: &Value,
) -> Result<bool, String> {
    let harness = step["harness"].as_str().ok_or(ERR_INVALID)?;
    let current = files::snapshot(ctx, path)
        .map_err(failure_text)?
        .ok_or("launcher disappeared before refresh")?;
    let current = String::from_utf8(current).map_err(|error| format!("read failed: {error}"))?;
    let recorded = workspaces.get(harness).and_then(Value::as_str);
    let installed =
        dispatch(&json!({"op": "context", "body": current, "install_workspace": recorded}))?;
    if installed["recognized"] != true {
        return Err("unrecognized shim body".to_owned());
    }
    let mut context = ctx.clone();
    context.home_explicit = installed["home"].is_string();
    if let Some(home) = installed["home"].as_str().filter(|home| !home.is_empty()) {
        context.home = PathBuf::from(home);
    }
    context.workspace = installed["workspace"]
        .as_str()
        .map(|workspace| PathBuf::from(if workspace.is_empty() { "." } else { workspace }));
    let mut shim = fields.clone();
    shim.insert("harness".to_owned(), json!(harness));
    shim.insert("launcher_name".to_owned(), step["canonical"].clone());
    let prepared = guard_shim::prepare(&context, &shim).map_err(failure_text)?;
    let expected = prepared["files"][0]["after"].as_str().ok_or(ERR_INVALID)?;
    let expected = String::from_utf8(STANDARD.decode(expected).map_err(|_| ERR_INVALID)?)
        .map_err(|_| ERR_INVALID)?;
    if step["legacy"] != true && normalize_newlines(&current) == normalize_newlines(&expected) {
        return Ok(false);
    }
    let answer = standalone_install::shim(&context, &shim)?;
    if answer["ok"] != true {
        let failure = &answer["failure"];
        return Err(failure["message"]
            .as_str()
            .or_else(|| failure["reason"].as_str())
            .unwrap_or(ERR_INVALID)
            .to_owned());
    }
    Ok(true)
}

fn normalize_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn failure_text(failure: Failure) -> String {
    match failure {
        Failure::Os(message)
        | Failure::Runtime(message)
        | Failure::Refusal(message)
        | Failure::NotFound(message) => message,
        other => format!("{other:?}"),
    }
}
