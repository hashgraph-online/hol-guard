//! Grok's install and uninstall plans: the two hook files, Guard's settings
//! in `.grok/config.toml`, the retired legacy block in `managed_config.toml`,
//! their backups and the install state. `grok_user_config` merges and removes
//! the TOML settings; this module snapshots the files and builds the plan.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::files::{self, path_value, render, text, Change, Doc};
use super::grok::{
    backup_path, config_path, grok_home, hooks_dir, legacy_path, observe_hook, pretool_hook,
    state_path, PRETOOL_FILE, PROMPT_FILE,
};
use super::grok_hook_command::Checker;
use super::kimi::{hook_command, utf8};
use super::shell_shim_wiring::{launch_environment, launch_environment_check};
use super::{path_text, Ctx, Failure, Spec, Step};
use crate::native_install_verdict::SystemRunner;
use crate::pyjson::PyVal;

const LABEL: &str = "Grok";
const STATE_NOT_OBJECT: &str = "Grok managed state must be a JSON object.";
const USER_CONFIG_MALFORMED: &str = "Grok user config answer is malformed";
const LEGACY_MALFORMED: &str = "Grok legacy settings answer is malformed";
const STATE_KEYS: [&str; 5] = [
    "added_deny_rules",
    "added_hook_events",
    "created_keys",
    "hook_command",
    "prior_compat_hooks",
];
const MISSING_OWNERSHIP_NOTE: &str =
    "Guard settings remain in .grok/config.toml because ownership records are missing; review the file manually.";

/// `parse_install_state`: the recorded state, `{}` when there is none.
fn install_state(bytes: Option<&[u8]>) -> Step<Vec<(String, PyVal)>> {
    let Some(bytes) = bytes else {
        return Ok(Vec::new());
    };
    let refused = || Failure::Refusal(STATE_NOT_OBJECT.to_owned());
    let raw = std::str::from_utf8(bytes).map_err(|_| refused())?;
    match crate::pyjson::parse(raw) {
        Ok(PyVal::Dict(entries)) => Ok(entries),
        _ => Err(refused()),
    }
}

fn state_field<'a>(state: &'a [(String, PyVal)], key: &str) -> Option<&'a PyVal> {
    state
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

/// The recorded `user_config_settings`, when it is an object.
fn owned_settings(state: &[(String, PyVal)]) -> Option<Value> {
    match state_field(state, "user_config_settings") {
        Some(settings @ PyVal::Dict(_)) => settings.to_json(),
        _ => None,
    }
}

/// `grok_user_config`, raising its refusal as Python's `ValueError`.
fn user_config(request: Value) -> Step<Map<String, Value>> {
    let answer = crate::grok_user_config_op::dispatch(&request).map_err(|_| Failure::Invalid)?;
    let Value::Object(answer) = answer else {
        return Err(Failure::Invalid);
    };
    match answer.get("error") {
        Some(Value::String(message)) if answer.len() == 1 => Err(Failure::Refusal(message.clone())),
        Some(_) => Err(Failure::Refusal(USER_CONFIG_MALFORMED.to_owned())),
        None => Ok(answer),
    }
}

/// `remove_legacy_settings`: Guard's block out of the legacy managed config,
/// with the compatibility hooks it replaced restored in recorded order.
fn legacy_settings(raw: Option<&[u8]>, state: &[(String, PyVal)]) -> Step<Option<Vec<u8>>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let pairs: Vec<Value> = match state_field(state, "prior_compat_hooks") {
        Some(PyVal::Dict(entries)) => entries
            .iter()
            .map(|(key, value)| json!([key, value.to_json()]))
            .collect(),
        _ => Vec::new(),
    };
    let request = json!({
        "text": utf8(raw.to_vec(), "Grok legacy settings")?,
        "prior_compat_hooks": pairs,
    });
    let answer = crate::grok_legacy_settings::dispatch(&request).map_err(|_| Failure::Invalid)?;
    match answer.as_object() {
        Some(fields) if fields.len() == 1 => fields
            .get("text")
            .and_then(Value::as_str)
            .map(|text| Some(text.as_bytes().to_vec()))
            .ok_or_else(|| Failure::Refusal(LEGACY_MALFORMED.to_owned())),
        _ => Err(Failure::Refusal(LEGACY_MALFORMED.to_owned())),
    }
}

fn hook_paths(ctx: &Ctx) -> Step<(PathBuf, PathBuf)> {
    let hooks = hooks_dir(ctx);
    let (pretool, prompt) = (hooks.join(PRETOOL_FILE), hooks.join(PROMPT_FILE));
    files::within_root(ctx, &grok_home(ctx), &pretool, LABEL)?;
    files::within_root(ctx, &grok_home(ctx), &prompt, LABEL)?;
    Ok((pretool, prompt))
}

fn guard_settings_paths(ctx: &Ctx) -> Step<(PathBuf, PathBuf)> {
    let (config, legacy) = (config_path(ctx), legacy_path(ctx));
    files::within_root(ctx, &grok_home(ctx), &config, LABEL)?;
    files::within_root(ctx, &grok_home(ctx), &legacy, LABEL)?;
    Ok((config, legacy))
}

/// The recorded install state, as Python's dict holds it.
type State = Vec<(String, PyVal)>;

/// The config text and recorded settings both phases of a merge read.
fn merge_inputs(ctx: &Ctx, config: &Path) -> Step<(String, Value, State)> {
    let existing = match files::snapshot(ctx, config)? {
        Some(bytes) => utf8(bytes, "Grok config")?,
        None => String::new(),
    };
    let state = install_state(files::snapshot(ctx, &state_path(ctx))?.as_deref())?;
    let previous = owned_settings(&state).unwrap_or_else(|| json!({}));
    Ok((existing, previous, state))
}

/// The generated hook clients the user config still names.
fn candidate_commands(existing: &str, previous: &Value) -> Step<Vec<String>> {
    let answer = user_config(json!({
        "existing_text": existing,
        "previous_state": previous,
        "mode": "candidates",
    }))?;
    let commands = match answer.get("commands") {
        Some(Value::Array(commands)) => commands
            .iter()
            .map(|command| command.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>(),
        _ => None,
    };
    commands.ok_or_else(|| Failure::Refusal(USER_CONFIG_MALFORMED.to_owned()))
}

/// The command a hook would run now.
pub(super) fn hook_candidates(ctx: &Ctx, fields: &Map<String, Value>) -> Step<Value> {
    let (config, _) = guard_settings_paths(ctx)?;
    let (existing, previous, _) = merge_inputs(ctx, &config)?;
    candidate_commands(&existing, &previous)?;
    Ok(json!({ "hook_command": hook_command(ctx, fields)? }))
}

/// The candidates whose generated client no longer exists, which the merge
/// drops as retired.
fn retired_commands(ctx: &Ctx, command: &str, candidates: Vec<String>) -> Vec<String> {
    let mut runner = SystemRunner;
    let mut checker = Checker::new(ctx, cfg!(target_os = "macos"), &mut runner);
    candidates
        .into_iter()
        .filter(|candidate| checker.is_missing(candidate, command))
        .collect()
}

/// `mode` of an existing file, else the default.
fn existing_mode(ctx: &Ctx, path: &Path, before: Option<&Vec<u8>>, default: u32) -> Step<u32> {
    match before {
        Some(_) => files::mode(ctx, path).ok_or(Failure::Invalid),
        None => Ok(default),
    }
}

fn hook_json(value: &PyVal) -> Step<Vec<u8>> {
    Ok(format!("{}\n", render(value)?).into_bytes())
}

pub(super) fn prepare_install(spec: &Spec, ctx: &Ctx, fields: &Map<String, Value>) -> Step<Value> {
    let shim = files::shim_manifest(fields)?;
    let selection = guard_command::harness_delivery::shim_selection(spec.harness);
    launch_environment_check(ctx, spec.harness, selection)?;
    let (config, legacy) = guard_settings_paths(ctx)?;
    let command = hook_command(ctx, fields)?;
    let (pretool, prompt) = hook_paths(ctx)?;
    let state = state_path(ctx);
    let paths = [
        config.clone(),
        pretool.clone(),
        prompt.clone(),
        state.clone(),
        legacy,
    ];
    let snapshots = paths
        .iter()
        .map(|path| files::snapshot(ctx, path))
        .collect::<Step<Vec<_>>>()?;
    let (existing, previous, recorded) = merge_inputs(ctx, &config)?;
    let retired = retired_commands(ctx, &command, candidate_commands(&existing, &previous)?);
    let merged = user_config(json!({
        "existing_text": existing,
        "previous_state": previous,
        "hook_command": command,
        "mode": "merge",
        "retired_commands": retired,
    }))?;
    let owned = match merged.get("state") {
        Some(Value::Object(owned))
            if owned.len() == STATE_KEYS.len()
                && STATE_KEYS.iter().all(|key| owned.contains_key(*key)) =>
        {
            crate::pyjson::parse(&Value::Object(owned.clone()).to_string())
                .map_err(|_| Failure::Invalid)?
        }
        _ => return Err(Failure::Refusal(USER_CONFIG_MALFORMED.to_owned())),
    };
    let merged_text = merged
        .get("merged")
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::Refusal(USER_CONFIG_MALFORMED.to_owned()))?;
    let mut record = Doc::default();
    record
        .set("managed_config_path", path_value(&config))
        .set("pretool_hook_path", path_value(&pretool))
        .set("prompt_hook_path", path_value(&prompt))
        .set("user_config_settings", owned);
    let after = [
        Some(merged_text.as_bytes().to_vec()),
        Some(hook_json(&pretool_hook(&command))?),
        Some(hook_json(&observe_hook(&command))?),
        Some(hook_json(&record.value())?),
        legacy_settings(snapshots[4].as_deref(), &recorded)?,
    ];
    let mut changes = Vec::new();
    let recorded_keys = [None, Some("pretool_hook_path"), Some("prompt_hook_path")];
    for (((path, source), written), key) in
        paths.iter().zip(&snapshots).zip(&after).zip(recorded_keys)
    {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
        let backup = backup_path(ctx, &name.unwrap_or_default());
        let before = files::snapshot(ctx, &backup)?;
        let mode = existing_mode(ctx, &backup, before.as_ref(), 0o644)?;
        // A hook an earlier install recorded, or the file this one writes, is
        // Guard's own; only a user's file becomes the backup.
        let guard_owned = key.is_some_and(|key| match state_field(&recorded, key) {
            Some(PyVal::Str(owned)) => *owned == path_text(path),
            _ => false,
        });
        let user_source = source
            .clone()
            .filter(|bytes| !guard_owned && Some(bytes) != written.as_ref());
        let after_mode = match (&before, &user_source) {
            (None, Some(_)) => files::mode(ctx, path).ok_or(Failure::Invalid)?,
            _ => mode,
        };
        let restored = before.clone().or(user_source);
        let mut change = Change::at(ctx, &backup, before, restored, mode);
        change.after_mode = after_mode;
        changes.push(change);
    }
    for ((path, before), after) in paths.iter().zip(snapshots).zip(after) {
        let mode = existing_mode(ctx, path, before.as_ref(), 0o644)?;
        changes.push(Change::at(ctx, path, before, after, mode));
    }
    let mut notes: Vec<PyVal> = [
        "Guard catch-all PreToolUse hook installed in .grok/hooks/hol-guard-pretooluse.json",
        "Guard prompt screening and lifecycle observation hooks installed",
        "Guard permission rules and backup hooks installed in .grok/config.toml",
    ]
    .into_iter()
    .map(text)
    .collect();
    notes.extend(files::shim_notes(&shim));
    let mut manifest = Doc::default();
    manifest
        .set("harness", text(spec.harness))
        .set("active", PyVal::Bool(true))
        .spread(&shim)
        .set("config_path", path_value(&config))
        .set("managed_config_path", path_value(&config))
        .set("managed_hooks_path", path_value(&pretool))
        .set("pretool_hook_path", path_value(&pretool))
        .set("prompt_hook_path", path_value(&prompt))
        .set(
            "protection_artifact_paths",
            PyVal::List(vec![
                path_value(&config),
                path_value(&pretool),
                path_value(&prompt),
            ]),
        )
        .set("notes", PyVal::List(notes));
    // Last, so a refused install leaves the links as they were.
    launch_environment(ctx, spec.harness, selection)?;
    Ok(json!({
        "files": changes.iter().map(Change::wire).collect::<Vec<_>>(),
        "manifest": render(&manifest.value())?,
    }))
}

/// `str.rstrip()`: Python's whitespace includes the separators U+001C-U+001F.
fn python_rstrip(value: &str) -> &str {
    value.trim_end_matches(|character: char| {
        character.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&character)
    })
}

/// `uninstall_settings` and the hook restores: Guard's settings out of both
/// configs, each hook file back from its backup or removed, then the state.
pub(super) fn prepare_uninstall(ctx: &Ctx) -> Step<Value> {
    let state_file = state_path(ctx);
    let state = if ctx.absolute(&state_file).is_file() {
        let bytes = std::fs::read(ctx.absolute(&state_file))
            .map_err(|error| Failure::Os(error.to_string()))?;
        install_state(Some(&bytes))?
    } else {
        Vec::new()
    };
    let read = |path: &Path| {
        std::fs::read(ctx.absolute(path)).map_err(|error| Failure::Os(error.to_string()))
    };
    let config = config_path(ctx);
    let owned = owned_settings(&state);
    let config_present = ctx.absolute(&config).is_file();
    let cleanup_incomplete = owned.is_none() && config_present;
    let mut writes = Vec::new();
    match owned {
        None => {}
        Some(owned) if config_present => {
            files::within_root(ctx, &grok_home(ctx), &config, LABEL)?;
            let answer = user_config(json!({
                "existing_text": utf8(read(&config)?, "Grok config")?,
                "mode": "remove",
                "previous_state": owned,
            }))?;
            let restored = answer
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| Failure::Refusal(USER_CONFIG_MALFORMED.to_owned()))?;
            let restored = format!("{}\n", python_rstrip(restored));
            writes.push(json!({"path": path_text(&config), "text": restored, "raw": true}));
        }
        _ => {}
    }
    let legacy = legacy_path(ctx);
    if ctx.absolute(&legacy).is_file() {
        files::within_root(ctx, &grok_home(ctx), &legacy, LABEL)?;
        let before = read(&legacy)?;
        if let Some(after) = legacy_settings(Some(&before), &state)? {
            if after != before {
                let after = utf8(after, "Grok legacy settings")?;
                writes.push(json!({"path": path_text(&legacy), "text": after, "raw": true}));
            }
        }
    }
    let mut copies = Vec::new();
    let mut deletes = Vec::new();
    let (pretool, prompt) = hook_paths(ctx)?;
    for (hook, name) in [(pretool, PRETOOL_FILE), (prompt, PROMPT_FILE)] {
        let backup = backup_path(ctx, name);
        if ctx.absolute(&backup).is_file() {
            copies.push(json!({"from": path_text(&backup), "to": path_text(&hook)}));
        } else if ctx.absolute(&hook).is_file() {
            deletes.push(path_text(&hook));
        }
    }
    if ctx.absolute(&state_file).is_file() {
        deletes.push(path_text(&state_file));
    }
    let mut finish = vec![
        "Guard hook files and launcher removed.",
        "User .grok/config.toml, auth, skills, plugins, and sessions were preserved.",
    ];
    if cleanup_incomplete {
        finish.push(MISSING_OWNERSHIP_NOTE);
    }
    // Last, so a refused uninstall leaves the links as they were.
    launch_environment(ctx, "grok", None)?;
    Ok(json!({
        "writes": writes,
        "copies": copies,
        "deletes": deletes,
        "finish": {"notes": finish, "cleanup_incomplete": cleanup_incomplete},
    }))
}
