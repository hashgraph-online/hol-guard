//! Claude Code's own sandbox and Guard's box (GSB-T050, PRD H13).
//!
//! With `sandbox.enabled`, Claude Code starts every Bash call under its own
//! Seatbelt profile on macOS, and macOS refuses a second profile inside the
//! first. A call Guard routes into its box then fails before it runs, and
//! the agent issues it again. A hook's `allow` with `dangerouslyDisableSandbox`
//! set does not help: leaving the sandbox still needs the person's
//! permission, so the call stops for a prompt.
//!
//! `sandbox.excludedCommands` is the profile's switch. An entry `<prefix>:*`
//! takes a command starting with that text out of Claude's sandbox and asks
//! nothing more. Install and the post-update refresh add one entry for each
//! way Guard starts its sink: the runtime's own sink and the isolated Python
//! CLI's `guard execute-contained-test`. Only Guard's box calls leave
//! Claude's sandbox; every other call stays in it. A command the agent
//! writes with that prefix still passes Guard's hook first, and the sink
//! checks its request digest and judges the command again before it runs.
//!
//! The entries are written whether or not the sandbox is on. Claude merges
//! its sandbox settings across scopes Guard does not own, so an entry in
//! the user scope is what keeps a project that turns the sandbox on working.
//! Where Claude ignores the exclusion (managed settings that forbid
//! unsandboxed commands, `claude mcp serve`), the box still cannot start
//! inside Claude's sandbox and the sink refuses: the call fails closed and
//! never runs outside a box. A frozen build starts its sink through a
//! launcher this module does not name, so it adds only the runtime entry.
//!
//! An entry is Guard's when it ends with one of the sink suffixes below, so
//! a refresh after an update replaces the entries of an older runtime path,
//! and uninstall takes them all back out. The person's own entries are kept.

use std::path::Path;

use super::files::Object;
use super::{caller, Ctx, Failure, Step};
use crate::pyjson::PyVal;

const SANDBOX: &str = "sandbox";
const EXCLUDED: &str = "excludedCommands";
/// The runtime's own sink verb (`contained_workspace_sink::SINK_COMMAND`),
/// spelled here because that module is built only on Unix.
const NATIVE_SINK_VERB: &str = "contained-workspace-sink";
const PYTHON_SINK: [&str; 2] = ["guard", "execute-contained-test"];
const NOT_OBJECT: &str =
    "The settings `sandbox` value must be a JSON object to let Guard's box run in Claude Code.";
const NOT_LIST: &str =
    "The settings `sandbox.excludedCommands` value must be a list to let Guard's box run in Claude Code.";

/// Brings Guard's `sandbox.excludedCommands` entries in `payload` in line
/// with `wanted`, naming `runtime` as the native sink. Answers whether
/// `payload` changed.
pub(super) fn wire(
    ctx: &Ctx,
    payload: &mut Object,
    wanted: bool,
    runtime: Option<&Path>,
) -> Step<bool> {
    let entries = if wanted {
        entries(ctx, runtime)?
    } else {
        Vec::new()
    };
    let sandbox = match payload.entries.iter().find(|(key, _)| key == SANDBOX) {
        Some((_, PyVal::Dict(sandbox))) => sandbox.clone(),
        Some(_) if entries.is_empty() => return Ok(false),
        Some(_) => return Err(Failure::Refusal(NOT_OBJECT.to_owned())),
        None if entries.is_empty() => return Ok(false),
        None => Vec::new(),
    };
    let current = match sandbox.iter().find(|(key, _)| key == EXCLUDED) {
        Some((_, PyVal::List(items))) => items.clone(),
        Some(_) if entries.is_empty() => return Ok(false),
        Some(_) => return Err(Failure::Refusal(NOT_LIST.to_owned())),
        None => Vec::new(),
    };
    let mut kept: Vec<PyVal> = current
        .iter()
        .filter(|item| !owned(item))
        .cloned()
        .collect();
    kept.extend(entries.into_iter().map(PyVal::Str));
    if kept == current {
        return Ok(false);
    }
    let mut sandbox: Vec<_> = sandbox
        .into_iter()
        .filter(|(key, _)| key != EXCLUDED)
        .collect();
    if !kept.is_empty() {
        sandbox.push((EXCLUDED.to_owned(), PyVal::List(kept)));
    }
    if sandbox.is_empty() {
        payload.entries.retain(|(key, _)| key != SANDBOX);
    } else {
        payload.set(SANDBOX, PyVal::Dict(sandbox));
    }
    Ok(true)
}

/// The entries for this build: the runtime's sink, then the Python CLI's.
fn entries(ctx: &Ctx, runtime: Option<&Path>) -> Step<Vec<String>> {
    let mut entries = Vec::new();
    if let Some(runtime) = runtime.and_then(Path::to_str) {
        entries.push(entry(&[runtime.to_owned(), NATIVE_SINK_VERB.to_owned()]));
    }
    if !caller::frozen(ctx)? {
        let python = caller::executable(ctx)?;
        let root = Path::new(caller::package_root(ctx)?);
        let args = PYTHON_SINK.map(str::to_owned);
        let command = crate::hook_process_spawn::isolated_guard_cli_command(python, root, &args);
        entries.push(entry(&command));
    }
    Ok(entries)
}

/// The prefix rule for `argv` as Claude's Bash tool sees the rewritten call.
fn entry(argv: &[String]) -> String {
    format!("{}:*", crate::mcp_proxy_shlex::join(argv))
}

/// Whether `settings` turn Claude's sandbox on without any of Guard's
/// entries, so Guard's box calls would start inside it and fail.
pub(super) fn missing(settings: &serde_json::Value) -> bool {
    let sandbox = &settings[SANDBOX];
    sandbox["enabled"] == true
        && !sandbox[EXCLUDED].as_array().is_some_and(|items| {
            items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(owned_text)
        })
}

/// Whether Guard wrote `item`: a prefix rule ending in one of its sinks.
fn owned(item: &PyVal) -> bool {
    matches!(item, PyVal::Str(text) if owned_text(text))
}

fn owned_text(text: &str) -> bool {
    [
        format!(" {NATIVE_SINK_VERB}:*"),
        format!(" {}:*", PYTHON_SINK.join(" ")),
    ]
    .iter()
    .any(|suffix| text.ends_with(suffix.as_str()))
}

#[cfg(test)]
#[path = "claude_sandbox_exclusion_tests.rs"]
mod tests;
