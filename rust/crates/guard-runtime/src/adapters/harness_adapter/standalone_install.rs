//! The installs that stand alone, each under its own native installation
//! transaction: one harness's launcher shim, the shell profile's PATH block
//! and Cursor's and Claude's native hooks.
//!
//! The request carries what `managed_install` does (`client_pid`, `thread`,
//! `transition`, `interpreter` and `shell_profile`, plus `actor`,
//! `process_identity` and `deadline_ms`, or the `owner` token of a transaction
//! the caller already holds). Each install answers `{ok: true, manifest}` after
//! journaling every write under the owner. An owned failure answers `{ok: false, failure}`.
//!
//! - `shim_install` takes `harness`, `launcher_name` and `display_name`.
//! - `profile_install` takes nothing more. It answers the profile's manifest
//!   without taking any lock when the profile needs no change.
//! - `cursor_hooks_install` publishes Cursor's hooks-only plan, then requires
//!   the hooks Cursor now reads to be Guard's.
//! - `cursor_hooks_rebind` repeats the stale check as the installation owner
//!   before publishing the same hooks-only plan.
//! - `claude_refresh_owned` can supply verified daemon facts and answers
//!   with the refreshed settings like `refresh`.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use super::managed_install::{finish, within, MAX_WAIT};
use super::managed_install_target::{published, stopped, Owned, INVALID};
use super::{answer, caller, describe, route, shim_profile, shims_apply, Ctx, Failure, Spec};
use crate::claude_session_start_live::{verified_installed_daemon, InstalledDaemon};
use crate::runner_authority_op::{KindResult, ERR_INVALID};
use crate::transition_files::Owner;

const SHIM_KEYS: [&str; 3] = ["harness", "launcher_name", "display_name"];
const CLAUDE_FACT_PROBE_BUDGET: Duration = Duration::from_millis(250);

/// The fields `apply_guard_shims` takes from the caller's process.
fn process_fields(fields: &Map<String, Value>) -> Map<String, Value> {
    let mut asked = Map::new();
    for key in ["interpreter", "transition"] {
        asked.insert(key.into(), fields.get(key).cloned().unwrap_or(Value::Null));
    }
    asked
}

/// `install_guard_shim`: the launcher of one harness, published and journaled.
pub(super) fn shim(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let target = ctx.guard_home.join("bin");
    finish(within(ctx, fields, &target, |owner| {
        let mut entry = Map::new();
        for key in SHIM_KEYS {
            entry.insert(key.into(), fields.get(key).cloned().unwrap_or(Value::Null));
        }
        let mut asked = process_fields(fields);
        asked.insert("shims".into(), json!([entry]));
        let applied = shims_apply::apply_guard_shims(ctx, &asked).map_err(stopped)?;
        published(owner, applied.get("publish"))?;
        let manifest = applied
            .get("shims")
            .and_then(Value::as_array)
            .and_then(|manifests| manifests.first())
            .and_then(Value::as_str)
            .ok_or(INVALID)?;
        Ok(json!({ "ok": true, "manifest": manifest }))
    }))
}

/// `ensure_guard_shim_path_in_shell_profile`: the PATH block of the user's
/// shell profile.
pub(super) fn profile(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let Some(Value::Object(shell)) = fields.get("shell_profile") else {
        return Err(ERR_INVALID);
    };
    let prepared = match shim_profile::prepare(ctx, shell) {
        Ok(prepared) => prepared,
        Err(failure) => return answer(Err(failure)),
    };
    let nothing_to_write = prepared
        .get("files")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if nothing_to_write {
        return Ok(json!({ "ok": true, "manifest": prepared.get("manifest") }));
    }
    let target = ctx.guard_home.join("bin");
    finish(within(ctx, fields, &target, |owner| {
        let mut asked = process_fields(fields);
        asked.insert("shims".into(), json!([]));
        asked.insert("profile".into(), Value::Object(shell.clone()));
        let applied = shims_apply::apply_guard_shims(ctx, &asked).map_err(stopped)?;
        published(owner, applied.get("publish"))?;
        Ok(json!({ "ok": true, "manifest": applied.get("profile") }))
    }))
}

/// `install_cursor_hooks`: Cursor's hooks and the script they run.
pub(super) fn cursor_hooks(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let spec = describe::spec("cursor").ok_or(ERR_INVALID)?;
    let target = ctx.guard_home.join("managed");
    finish(within(ctx, fields, &target, |owner| {
        let manifest = apply_cursor_hooks(spec, ctx, fields, owner, false)?;
        Ok(json!({"ok": true, "manifest": manifest}))
    }))
}

fn apply_cursor_hooks(
    spec: &Spec,
    ctx: &Ctx,
    fields: &Map<String, Value>,
    owner: &mut Owner,
    require_managed_scripts: bool,
) -> Owned<String> {
    let mut plan = Map::new();
    plan.insert("plan_op".into(), json!("hooks_install"));
    plan.insert("removals".into(), json!(true));
    if require_managed_scripts {
        plan.insert("require_managed_scripts".into(), json!(true));
    }
    plan.insert(
        "transition".into(),
        fields.get("transition").cloned().unwrap_or(Value::Null),
    );
    let applied = shims_apply::apply_plan(spec, ctx, &plan).map_err(stopped)?;
    // The plan also retires the project-local hooks an older install wrote.
    published(owner, applied.get("publish"))?;
    route(spec, "verify", ctx, &Map::new()).map_err(stopped)?;
    applied
        .get("manifest")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(INVALID)
}

/// A current or absent hook needs no installation owner. Probe again under
/// the owner if a concurrent installer or user edit may have changed it.
pub(super) fn cursor_reconcile(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let spec = describe::spec("cursor").ok_or(ERR_INVALID)?;
    match route(spec, "rebind", ctx, &Map::new()) {
        Ok(current) if current["install"] == true => cursor_rebind(ctx, fields),
        current => answer(current),
    }
}

/// Refresh only a still-stale managed script under the installation owner.
pub(super) fn cursor_rebind(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let spec = describe::spec("cursor").ok_or(ERR_INVALID)?;
    let target = ctx.guard_home.join("managed");
    finish(within(ctx, fields, &target, |owner| {
        let current = route(spec, "rebind", ctx, &Map::new()).map_err(stopped)?;
        if current["install"] != true {
            return Ok(current);
        }
        apply_cursor_hooks(spec, ctx, fields, owner, true)?;
        Ok(json!({"rebound": true, "reason": "cursor_hook_script_rebound"}))
    }))
}

/// Refresh Claude's settings under the same owner that admits the write.
pub(super) fn claude_refresh(ctx: &Ctx, fields: &Map<String, Value>) -> KindResult {
    let started = Instant::now();
    if fields.contains_key("owner")
        || fields
            .get("held_dirs")
            .is_some_and(|held| !matches!(held, Value::Array(leases) if leases.is_empty()))
    {
        return finish(Err(INVALID));
    }
    let spec = describe::spec("claude-code").ok_or(ERR_INVALID)?;
    let initial = claude_refresh_transaction(ctx, fields, spec, None);
    if fields.get("native_live_facts") != Some(&Value::Bool(true))
        || !matches!(&initial, Ok(answer) if answer == &json!({"reply": {"facts": null}}))
    {
        return finish(initial);
    }
    let Some(end) = fields
        .get("deadline_ms")
        .and_then(Value::as_u64)
        .and_then(|millis| started.checked_add(Duration::from_millis(millis).min(MAX_WAIT)))
    else {
        return finish(initial);
    };
    let probe_end = end.min(Instant::now() + CLAUDE_FACT_PROBE_BUDGET);
    let Some((daemon, state_path)) = claude_installed_daemon(ctx, probe_end) else {
        return finish(initial);
    };
    let remaining = end.saturating_duration_since(Instant::now()).as_millis() as u64;
    if remaining == 0 {
        return finish(initial);
    }
    let mut followup = fields.clone();
    followup.insert("deadline_ms".into(), json!(remaining));
    followup.insert(
        "facts".into(),
        json!(json!({"daemon_url": daemon.url}).to_string()),
    );
    finish(claude_refresh_transaction(
        ctx,
        &followup,
        spec,
        Some((&daemon, &state_path, end)),
    ))
}

fn claude_installed_daemon(ctx: &Ctx, end: Instant) -> Option<(InstalledDaemon, PathBuf)> {
    if caller::frozen(ctx).ok()? || Instant::now() >= end {
        return None;
    }
    let state_path = ctx.absolute(&ctx.guard_home).join("daemon-state.json");
    let daemon = verified_installed_daemon(
        &state_path,
        caller::resolved_executable(ctx).ok()?,
        caller::package_root(ctx).ok()?,
        caller::version(ctx).ok()?,
        false,
        end,
    )?;
    Some((daemon, state_path))
}

fn claude_refresh_transaction(
    ctx: &Ctx,
    fields: &Map<String, Value>,
    spec: &Spec,
    verified: Option<(&InstalledDaemon, &Path, Instant)>,
) -> Owned<Value> {
    within(ctx, fields, &ctx.guard_home.join("managed"), |_| {
        if verified.is_some_and(|(daemon, state_path, end)| {
            !daemon.still_current(state_path) || Instant::now() >= end
        }) {
            return Ok(json!({"reply": {"facts": null}}));
        }
        match route(spec, "refresh", ctx, fields) {
            // The writer asks for daemon facts before touching the settings.
            // A second request with those facts must pass ownership again.
            Err(Failure::Reply(needed)) => Ok(json!({"reply": needed})),
            result => result.map_err(stopped),
        }
    })
}
