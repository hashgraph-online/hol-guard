//! Reconcile active managed hooks and verify the repaired artifacts.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::kimi::expand_user;
use super::managed_install::{run, within};
use super::managed_install_target::{stopped, Owned, INVALID};
use super::{
    describe, live_hook_verification, managed_store, path_text, repair_artifact_plan, route,
    skills_scan, Ctx, Failure, Step,
};
use crate::hook_launch_scan::{scan_install, Install, Interpreter};
use crate::transition_files::resolve_lenient;

/// Outcomes of a daemon-owned managed hook repair pass.
#[derive(Default)]
pub(crate) struct DaemonHookRepair {
    pub(crate) repaired: Vec<String>,
    pub(crate) failed: Vec<String>,
    pub(crate) unknown: bool,
    pub(crate) has_active: bool,
}

/// Repair only active rows selected by this daemon. The library supplies the
/// process-specific rendering facts without owning a write or selecting targets.
pub(crate) fn repair_daemon_hooks(
    guard_home: &Path,
    deadline: Instant,
    mut facts: impl FnMut(&str, Option<&str>) -> Option<Value>,
) -> DaemonHookRepair {
    let Ok(installs) = managed_store::managed_installs(guard_home) else {
        return DaemonHookRepair {
            unknown: true,
            ..Default::default()
        };
    };
    let current_home = resolve_lenient(guard_home);
    let mut result = DaemonHookRepair::default();
    for row in installs.iter().filter(|row| row["active"] == true) {
        let Some(harness) = row["harness"].as_str() else {
            continue;
        };
        let target_workspace = workspace(&row["workspace"]);
        let answer = facts(harness, target_workspace).and_then(|input| {
            let remaining = deadline.saturating_duration_since(Instant::now());
            daemon_target(&current_home, harness, target_workspace, input, remaining).ok()
        });
        match answer {
            Some(answer) if answer["failed"] == json!([]) => {
                if answer["repaired"]
                    .as_array()
                    .is_some_and(|names| !names.is_empty())
                {
                    result.repaired.push(harness.to_owned());
                }
            }
            _ => result.failed.push(harness.to_owned()),
        }
    }
    let active = managed_store::managed_installs(guard_home)
        .map(|rows| rows.iter().any(|row| row["active"] == true));
    result.unknown = active.is_err();
    result.has_active = active.unwrap_or(false);
    result
}

fn daemon_target(
    guard_home: &Path,
    harness: &str,
    target_workspace: Option<&str>,
    input: Value,
    remaining: Duration,
) -> Step<Value> {
    let deadline_ms = remaining.min(Duration::from_secs(5)).as_millis() as u64;
    if deadline_ms == 0 {
        return Err(Failure::Invalid);
    }
    let Value::Object(mut fields) = input else {
        return Err(Failure::Invalid);
    };
    let ctx = Ctx::parse(fields.get("context"))?;
    if ctx.resolved(&ctx.guard_home) != guard_home {
        return Err(Failure::Invalid);
    }
    let candidate = fields
        .get("candidate")
        .and_then(Value::as_object)
        .ok_or(Failure::Invalid)?;
    if candidate.get("harness").and_then(Value::as_str) != Some(harness)
        || candidate.get("workspace").and_then(Value::as_str) != target_workspace
    {
        return Err(Failure::Invalid);
    }
    insert_daemon_owner(&mut fields, "managed.install", deadline_ms);
    reconcile(&ctx, &fields)
}

fn insert_daemon_owner(fields: &mut Map<String, Value>, actor: &str, deadline_ms: u64) {
    let pid = std::process::id();
    fields.extend([
        // Override nested install facts as well as the outer request.
        ("owner".into(), Value::Null),
        ("held_dirs".into(), json!([])),
        ("client_pid".into(), json!(pid)),
        ("thread".into(), json!(1)),
        ("actor".into(), json!(actor)),
        (
            "process_identity".into(),
            json!(format!("guard-runtime:{pid}")),
        ),
        ("deadline_ms".into(), json!(deadline_ms)),
    ]);
}

/// Refresh existing launchers or Cursor hook artifacts under this daemon's owner.
pub(crate) fn reconcile_daemon_artifact(
    guard_home: &Path,
    op: &str,
    mut fields: Map<String, Value>,
    deadline: Instant,
) -> Result<Value, String> {
    let invalid = || "invalid artifact facts".to_owned();
    let ctx = Ctx::parse(fields.get("context")).map_err(|_| invalid())?;
    if ctx.resolved(&ctx.guard_home) != resolve_lenient(guard_home) {
        return Err(invalid());
    }
    let actor = match op {
        "shim_refresh" => {
            if !guard_home.join("bin").is_dir() {
                return Ok(json!({"refreshed": [], "unchanged": [], "errors": []}));
            }
            let rows = managed_store::managed_installs(guard_home).map_err(|_| invalid())?;
            let workspaces: Map<String, Value> = rows
                .iter()
                .filter_map(|row| {
                    Some((
                        row["harness"].as_str()?.to_owned(),
                        json!(row["workspace"].as_str()?),
                    ))
                })
                .collect();
            fields.insert("workspaces".into(), json!(workspaces));
            "harness-shim.install"
        }
        "cursor_hooks_reconcile" => "cursor-hook-rebind",
        _ => return Err(invalid()),
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    let deadline_ms = remaining.min(Duration::from_secs(5)).as_millis() as u64;
    if deadline_ms == 0 {
        return Err("artifact reconciliation deadline expired".to_owned());
    }
    insert_daemon_owner(&mut fields, actor, deadline_ms);
    let answer = super::managed_install::route(op, &ctx, &fields)
        .ok_or_else(invalid)?
        .map_err(|error| error.to_owned())?;
    if answer["ok"] == false {
        return Err(answer["failure"]["message"]
            .as_str()
            .unwrap_or("artifact reconciliation failed")
            .to_owned());
    }
    Ok(answer)
}

/// Repair one active managed install within its own resident request budget.
/// The runtime rechecks readiness and verifies its writes under the install lock.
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
    let candidate = fields.get("candidate").ok_or(Failure::Invalid)?;
    let harness = candidate["harness"].as_str().ok_or(Failure::Invalid)?;
    let no_change = || json!({"repaired": [], "failed": []});
    let failure = || json!({"repaired": [], "failed": [harness]});
    let Some(row) = managed_store::managed_install_row(&ctx.guard_home, harness)? else {
        return Ok(no_change());
    };
    if row.data["active"] != true {
        return Ok(no_change());
    }
    let requested_workspace = workspace(&candidate["workspace"]);
    if workspace(&row.data["workspace"]) != requested_workspace {
        return Ok(failure());
    }
    let mut scoped = ctx.clone();
    scoped.workspace = resolved_workspace(ctx, requested_workspace);
    let paths = candidate["facts"]
        .as_object()
        .map_or_else(Vec::new, |facts| {
            repair_artifact_plan::artifact_paths(harness, &scoped, facts)
        });
    let needs_repair = |row: &managed_store::InstallRow| {
        let mut resolved = row.data.clone();
        resolved["workspace"] = json!(scoped.workspace);
        let scan = Install {
            harness: harness.to_owned(),
            manifest_json: row.data["manifest"]
                .as_object()
                .map(|_| row.manifest_json.clone()),
            extra_paths: paths.clone(),
            hooks_ready: live_hook_verification::repair_readiness(
                &verification,
                ctx,
                harness,
                &resolved,
                &codex,
                &extension,
            ) == Some(true),
        };
        scan_install(&scan, runtime_digest, &interpreter)["needs_repair"] != false
    };
    if !needs_repair(&row) {
        return Ok(no_change());
    }
    Ok(
        match repair_one(&scoped, fields, candidate, harness, needs_repair) {
            Ok(true) => json!({"repaired": [harness], "failed": []}),
            Ok(false) => no_change(),
            Err(_) => failure(),
        },
    )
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
    needs_repair: impl Fn(&managed_store::InstallRow) -> bool,
) -> Owned<bool> {
    let spec = describe::resolve(harness).ok_or(INVALID)?;
    let requested_workspace = workspace(&candidate["workspace"]);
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
        let surface = route(spec, "install_surface", ctx, &Map::new()).map_err(stopped)?;
        target["surface"] = surface["surface"].clone();
    }
    request.insert("command".to_owned(), json!("install"));
    request.insert("targets".to_owned(), json!([target]));
    request.insert("workspace".to_owned(), candidate["workspace"].clone());
    let target = ctx.guard_home.join("managed");
    let repaired = within(ctx, &request, &target, |owner| {
        let latest = managed_store::managed_install_row(&ctx.guard_home, harness)
            .map_err(stopped)?
            .ok_or(INVALID)?;
        if latest.data["active"] != true
            || workspace(&latest.data["workspace"]) != requested_workspace
        {
            return Err(INVALID);
        }
        if !needs_repair(&latest) {
            return Ok(false);
        }
        run(ctx, &request, owner)?;
        let latest = managed_store::managed_install_row(&ctx.guard_home, harness)
            .map_err(stopped)?
            .ok_or(INVALID)?;
        if needs_repair(&latest) {
            return Err(INVALID);
        }
        Ok(true)
    })?;
    if let Some(workspace) = ctx.workspace.as_ref().filter(|_| repaired) {
        request.insert("workspace_dir".to_owned(), json!(path_text(workspace)));
        let _ = skills_scan::dispatch(ctx, &request);
    }
    Ok(repaired)
}
