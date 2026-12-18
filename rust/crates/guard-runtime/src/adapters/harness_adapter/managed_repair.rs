//! Reconcile active managed hooks and verify the repaired artifacts.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::kimi::expand_user;
use super::managed_install::{run, within};
use super::managed_install_target::{stopped, Owned, INVALID};
use super::{
    describe, live_hook_verification, managed_store, path_text, repair_artifact_plan, route,
    skills_scan, Ctx, Failure, Step,
};
use crate::hook_launch_scan::{scan_install, Install, Interpreter};

struct Pending<'a> {
    stored_workspace: Option<&'a str>,
    workspace: Option<PathBuf>,
    scan: Install,
    candidate: Option<&'a Value>,
    applied: bool,
}

/// The process supplies rendering facts, while the runtime selects active
/// rows, inspects their hooks and verifies its own writes against the same
/// paths that prompted the repair.
pub(super) fn reconcile(ctx: &Ctx, fields: &Map<String, Value>) -> Step<Value> {
    let verification = Ctx::parse(fields.get("verification_context"))?;
    if verification.resolved(&verification.guard_home) != ctx.resolved(&ctx.guard_home) {
        return Err(Failure::Invalid);
    }
    let mut interpreter = fields
        .get("interpreter")
        .and_then(Value::as_object)
        .cloned()
        .ok_or(Failure::Invalid)?;
    interpreter.insert("guard_home".into(), json!(ctx.resolved(&ctx.guard_home)));
    let interpreter: Interpreter =
        serde_json::from_value(Value::Object(interpreter)).map_err(|_| Failure::Invalid)?;
    let runtime_digest = fields.get("runtime_digest").and_then(Value::as_str);
    let codex = fields
        .get("codex")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut extension = Map::new();
    if let Some(runtime) = fields.get("runtime") {
        extension.insert("runtime".into(), runtime.clone());
    }
    let candidates = fields
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or(Failure::Invalid)?;
    let needs_repair =
        |row: &managed_store::InstallRow, workspace: Option<&Path>, scan: &mut Install| {
            let mut resolved = row.data.clone();
            resolved["workspace"] = json!(workspace);
            scan.hooks_ready = row.data["active"] == true
                && live_hook_verification::repair_readiness(
                    &verification,
                    ctx,
                    &scan.harness,
                    &resolved,
                    &codex,
                    &extension,
                ) == Some(true);
            scan.manifest_json = row.data["manifest"]
                .as_object()
                .map(|_| row.manifest_json.clone());
            scan_install(scan, runtime_digest, &interpreter)["needs_repair"] != false
        };
    let mut pending = Vec::new();
    let rows = managed_store::managed_install_rows(&ctx.guard_home)?;
    for row in rows.iter().filter(|row| row.data["active"] == true) {
        let harness = row.data["harness"].as_str().ok_or(Failure::Invalid)?;
        let mut scoped = ctx.clone();
        let stored_workspace = workspace(&row.data["workspace"]);
        scoped.workspace = resolved_workspace(ctx, stored_workspace);
        let matching = candidates.iter().find(|candidate| {
            candidate["harness"] == harness
                && workspace(&candidate["workspace"]) == stored_workspace
        });
        let paths = matching
            .and_then(|target| target["facts"].as_object())
            .map_or_else(Vec::new, |facts| {
                repair_artifact_plan::artifact_paths(harness, &scoped, facts)
            });
        let mut scan = Install {
            harness: harness.to_owned(),
            manifest_json: None,
            extra_paths: paths,
            hooks_ready: false,
        };
        if needs_repair(row, scoped.workspace.as_deref(), &mut scan) {
            pending.push(Pending {
                stored_workspace,
                workspace: scoped.workspace,
                scan,
                candidate: matching,
                applied: false,
            });
        }
    }
    for target in &mut pending {
        target.applied = target.candidate.is_some_and(|candidate| {
            repair_one(ctx, fields, candidate, &target.scan.harness).is_ok()
        });
    }
    let mut repaired = Vec::new();
    let mut failed = Vec::new();
    for mut target in pending {
        let confirmed = target.applied
            && managed_store::managed_install_row(&ctx.guard_home, &target.scan.harness)
                .ok()
                .flatten()
                .is_some_and(|latest| {
                    workspace(&latest.data["workspace"]) == target.stored_workspace
                        && !needs_repair(&latest, target.workspace.as_deref(), &mut target.scan)
                });
        if confirmed {
            repaired.push(target.scan.harness);
        } else {
            failed.push(target.scan.harness);
        }
    }
    Ok(json!({"repaired": repaired, "failed": failed}))
}

fn workspace(value: &Value) -> Option<&str> {
    value.as_str().filter(|path| !path.is_empty())
}

fn resolved_workspace(ctx: &Ctx, workspace: Option<&str>) -> Option<PathBuf> {
    workspace.map(|path| ctx.resolved(&expand_user(ctx, path)))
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
    context.workspace = resolved_workspace(ctx, requested_workspace);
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
