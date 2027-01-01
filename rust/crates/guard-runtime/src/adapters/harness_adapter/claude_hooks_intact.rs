//! Whether a changed Claude Code `settings.json` still holds Guard's hooks.
//!
//! The entries are compared whole with the ones an install would write now:
//! program, arguments, timeout, matcher and count. An entry that only keeps
//! Guard's marker is an altered one.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::{claude, claude_argv, claude_install_target, claude_sandbox_exclusion, Ctx};
use crate::claude_hook_fail_closed::unguarded;
use crate::claude_session_start_contract::{
    contract, handler_argv, is_guard_handler, runtime_groups_current, session_start_current,
    HookGroupsContract,
};

/// Answers `false` when the caller did not say which Guard asks, since the
/// entries it would write are then unknown.
pub(super) fn intact(ctx: &Ctx, install: &Value, path: &Path) -> bool {
    path == ctx.resolved(&claude::settings_path(ctx))
        && entries_intact(ctx, install, path).unwrap_or(false)
}

fn entries_intact(ctx: &Ctx, install: &Value, path: &Path) -> Option<bool> {
    let contract = contract().ok()?;
    let settings: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    if settings.get("disableAllHooks") == Some(&Value::Bool(true)) {
        return Some(false);
    }
    let mut ctx = ctx.clone();
    ctx.workspace = install
        .get("workspace")
        .and_then(Value::as_str)
        .filter(|workspace| !workspace.is_empty())
        .map(PathBuf::from);
    if claude_install_target::hooks_off(&ctx, path)
        || (!ctx.windows
            && claude_install_target::sandbox_on(&ctx, path)
            && !claude_sandbox_exclusion::present(&settings))
    {
        return Some(false);
    }
    // The daemon's port changes when it restarts. The bridge finds the live
    // one through the state file, so any local address in the entry is good.
    let facts = json!({ "daemon_url": daemon_url(&contract, &settings)? }).to_string();
    let fields = Map::from_iter([("facts".to_owned(), Value::from(facts))]);
    let facts = claude_argv::published_facts(&ctx, &fields).ok()?;
    let session = claude_argv::session_start_argv(&ctx, &facts, &contract).ok()?;
    let daemon = claude_argv::daemon_argv(&ctx, &facts, &contract).ok()?;
    Some(
        session_start_current(&contract, &settings, &session)
            && runtime_groups_current(&contract, &settings, &daemon),
    )
}

/// The local daemon address the first runtime group's Guard entry names.
fn daemon_url(contract: &HookGroupsContract, settings: &Value) -> Option<String> {
    let event = &contract.runtime_groups.first()?.event;
    let handler = settings["hooks"][event]
        .as_array()?
        .iter()
        .filter_map(|entry| entry["hooks"].as_array())
        .flatten()
        .find(|handler| is_guard_handler(contract, handler) == Ok(true))?;
    let argv: Vec<String> = handler_argv(handler.as_object()?)?
        .into_iter()
        .map(str::to_owned)
        .collect();
    let config: Value = serde_json::from_str(unguarded(&argv).last()?).ok()?;
    let url = config.get("fallback_daemon_url")?.as_str()?;
    url.strip_prefix("http://127.0.0.1:")?.parse::<u16>().ok()?;
    Some(url.to_owned())
}
