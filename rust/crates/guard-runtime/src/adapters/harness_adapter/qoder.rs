//! Qoder: Guard's hook groups in `~/.qoder/settings.json`. Qoder reads the same
//! Claude-shaped hook layout as Claude Code and merges every settings layer
//! additively, so Guard installs a catch-all `PreToolUse` group that screens
//! every tool (including `Agent` and MCP tools), the `UserPromptSubmit` prompt
//! gate and a passive `PostToolUse` audit callback. `qoder_hook_config` renders
//! the settings text; this module picks the paths, snapshots the file and
//! builds the plan.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::files::{self, adapter_result, manifest_answer, text, Change};
use super::kimi::{expand_user, guard_hook_args, hook_command, utf8};
use super::{common, detection, path_answer, path_text, which, Ctx, Failure, Spec, Step};
use crate::pyjson::PyVal;
use crate::zcode_hook_surface::render_file;

const QODER_DIR: &str = ".qoder";
const SETTINGS_FILE: &str = "settings.json";
/// The host handler timeout floor. Both timeouts grow with the configured
/// approval wait so an approved review resumes inside the hook; the bounded
/// hook's own deadline stays one grace below the host timeout so Qoder never
/// kills a hook before Guard's deny envelope lands.
const MIN_HOOK_TIMEOUT_SECONDS: i64 = 30;
const HOOK_GRACE_SECONDS: i64 = 5;
const INSTALLED_NOTE: &str = "Guard hook entries added to ~/.qoder/settings.json";
const REMOVED_NOTE: &str = "Guard hook entries removed from ~/.qoder/settings.json";

/// `load_guard_config(...).approval_wait_timeout_seconds`.
fn approval_wait(ctx: &Ctx) -> Step<i64> {
    crate::guard_config_load::approval_wait_timeout_seconds(
        &ctx.guard_home,
        ctx.workspace.as_deref(),
    )
    .map_err(Failure::Refusal)
}

/// The host handler timeout: the approval wait plus the wait's two grace
/// reserves, never below the fixed floor. Qoder's own handler timeout is the
/// only bound, so a wait longer than ten minutes is honored rather than
/// silently shortened into a hook that gives up before the approval lands.
fn hook_timeout(ctx: &Ctx) -> Step<i64> {
    let wait = approval_wait(ctx)?.max(0);
    let host = wait
        .checked_add(2 * HOOK_GRACE_SECONDS)
        .ok_or_else(|| Failure::Refusal("Qoder approval wait is too large to time".to_owned()))?;
    Ok(MIN_HOOK_TIMEOUT_SECONDS.max(host))
}

/// `QODER_CONFIG_DIR`, expanded and resolved, or `~/.qoder`.
fn qoder_config_dir(ctx: &Ctx) -> PathBuf {
    match ctx
        .env("QODER_CONFIG_DIR")
        .filter(|value| !value.is_empty())
    {
        Some(value) => ctx.resolved(&expand_user(ctx, value)),
        None => ctx.home.join(QODER_DIR),
    }
}

fn managed_config(ctx: &Ctx) -> PathBuf {
    qoder_config_dir(ctx).join(SETTINGS_FILE)
}

/// `guard_home/managed/qoder/{settings.json.backup, install.state.json}`, each
/// checked, like the other managed settings harnesses.
fn state_paths(ctx: &Ctx) -> Step<(PathBuf, PathBuf)> {
    let state_dir = ctx.guard_home.join("managed").join("qoder");
    let backup = state_dir.join(format!("{SETTINGS_FILE}.backup"));
    let state = state_dir.join("install.state.json");
    files::within_root(ctx, &ctx.guard_home, &state_dir, "Qoder state")?;
    files::within_root(ctx, &state_dir, &backup, "Qoder backup")?;
    files::within_root(ctx, &state_dir, &state, "Qoder state")?;
    Ok((backup, state))
}

/// The recorded install state, `{}` when it is unreadable or not an object.
fn json_payload(bytes: Option<&[u8]>) -> Map<String, Value> {
    match bytes.map(serde_json::from_slice::<Value>) {
        Some(Ok(Value::Object(state))) => state,
        _ => Map::new(),
    }
}

fn read_state(ctx: &Ctx, state: &Path) -> Map<String, Value> {
    let path = ctx.absolute(state);
    if !path.is_file() {
        return Map::new();
    }
    json_payload(std::fs::read(path).ok().as_deref())
}

/// The renderer's new settings text, or the refusal it answers.
fn hook_config(request: Value) -> Step<String> {
    let answer = crate::qoder_hook_config::dispatch(&request).map_err(|_| Failure::Invalid)?;
    if answer.get("refusal").is_some() {
        return Err(Failure::Refusal(
            "Qoder settings must be a JSON object.".to_owned(),
        ));
    }
    answer
        .get("text")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(Failure::Invalid)
}

fn prepare_install(spec: &Spec, ctx: &Ctx, fields: &Map<String, Value>) -> Step<Value> {
    let shim = files::shim_manifest(fields)?;
    let config = managed_config(ctx);
    files::within_root(ctx, &qoder_config_dir(ctx), &config, "Qoder")?;
    let (backup, state) = state_paths(ctx)?;
    // A reinstall under a different config dir would orphan the hooks Guard
    // wrote at the recorded path: uninstall reaches only that one file. Refuse
    // until the user uninstalls so every managed file stays reachable.
    if let Some(previous) = read_state(ctx, &state)
        .get("managed_settings_path")
        .and_then(Value::as_str)
    {
        if Path::new(previous) != config.as_path() {
            return Err(Failure::Refusal(format!(
                "Qoder hooks are already installed at {previous}; uninstall first"
            )));
        }
    }
    let command = hook_command(ctx, fields)?;
    let before = files::snapshot(ctx, &config)?;
    let existing = match &before {
        Some(bytes) => Some(utf8(bytes.clone(), "Qoder settings")?),
        None => None,
    };
    let updated = hook_config(json!({
        "op": "install",
        "text": existing,
        "hook_command": command,
        "timeout": hook_timeout(ctx)?,
    }))?;
    let mode = match &before {
        Some(_) => files::mode(ctx, &config).ok_or(Failure::Invalid)?,
        None => 0o644,
    };
    let backup_before = files::snapshot(ctx, &backup)?;
    let state_before = files::snapshot(ctx, &state)?;
    let backup_mode = match &backup_before {
        Some(_) => files::mode(ctx, &backup).ok_or(Failure::Invalid)?,
        None => mode,
    };
    let state_mode = match &state_before {
        Some(_) => files::mode(ctx, &state).ok_or(Failure::Invalid)?,
        None => 0o600,
    };
    // The backup is pristine: an existing one is kept, so a reinstall never
    // overwrites the settings Guard first found.
    let backup_after = backup_before.clone().or_else(|| before.clone());
    let state_text = render_file(
        vec![(
            "managed_settings_path".to_owned(),
            PyVal::Str(path_text(&config)),
        )],
        false,
    )
    .map_err(|_| Failure::Invalid)?;
    let changes = [
        Change::at(ctx, &backup, backup_before, backup_after, backup_mode),
        Change::at(ctx, &config, before, Some(updated.into_bytes()), mode),
        Change::at(
            ctx,
            &state,
            state_before,
            Some(state_text.into_bytes()),
            state_mode,
        ),
    ];
    let manifest = adapter_result(
        spec.harness,
        true,
        &config,
        &shim,
        vec![text(INSTALLED_NOTE)],
    );
    Ok(json!({
        "files": changes.iter().map(Change::wire).collect::<Vec<_>>(),
        "manifest": files::render(&manifest.value())?,
    }))
}

fn prepare_uninstall(ctx: &Ctx) -> Step<Value> {
    let (_, state) = state_paths(ctx)?;
    // Clean where the install wrote the hooks, not where the current
    // QODER_CONFIG_DIR points: the env may have moved since install.
    let config = read_state(ctx, &state)
        .get("managed_settings_path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| managed_config(ctx));
    let absolute = ctx.absolute(&config);
    let mut writes = Vec::new();
    if absolute.is_file() {
        let root = absolute
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| absolute.clone());
        files::within_root(ctx, &root, &config, "Qoder")?;
        let existing = std::fs::read(&absolute).map_err(|error| Failure::Os(error.to_string()))?;
        let existing = utf8(existing, "Qoder settings")?;
        let answer =
            crate::qoder_hook_config::dispatch(&json!({"op": "uninstall", "text": existing}))
                .map_err(|_| Failure::Invalid)?;
        if let Some(cleaned) = answer.get("text").and_then(Value::as_str) {
            writes.push(json!({"path": path_text(&config), "text": cleaned, "mode": null}));
        }
    }
    let deletes: Vec<String> = ctx
        .absolute(&state)
        .is_file()
        .then(|| path_text(&state))
        .into_iter()
        .collect();
    Ok(json!({"writes": writes, "deletes": deletes, "finish": {}}))
}

fn finish_uninstall(spec: &Spec, ctx: &Ctx, fields: &Map<String, Value>) -> Step<Value> {
    let shim = files::shim_manifest(fields)?;
    let config = managed_config(ctx);
    manifest_answer(adapter_result(
        spec.harness,
        false,
        &config,
        &shim,
        vec![text(REMOVED_NOTE)],
    ))
}

pub(crate) fn dispatch(
    spec: &Spec,
    op: &str,
    ctx: &Ctx,
    fields: &Map<String, Value>,
) -> Step<Value> {
    match op {
        "policy_path" => path_answer(&match &ctx.workspace {
            Some(workspace) => workspace.join(QODER_DIR).join("settings.local.json"),
            None => managed_config(ctx),
        }),
        "detect" => {
            let mut request = ctx.detection_request(spec.harness);
            request.insert(
                "config_dir".into(),
                json!(path_text(&qoder_config_dir(ctx))),
            );
            let found = crate::qoder_detect::detect(&Value::Object(request));
            let available = which::command_available(ctx, spec.executable, Some(&ctx.home), &[]);
            detection(spec, found, available)
        }
        "hook_spec" => Ok(json!({
            "cli_args": guard_hook_args(ctx, spec.harness),
            "timeout_seconds": hook_timeout(ctx)? - HOOK_GRACE_SECONDS,
        })),
        "prepare_install" => prepare_install(spec, ctx, fields),
        "prepare_uninstall" => prepare_uninstall(ctx),
        "finish_uninstall" => finish_uninstall(spec, ctx, fields),
        _ => common(spec, op, ctx),
    }
}
