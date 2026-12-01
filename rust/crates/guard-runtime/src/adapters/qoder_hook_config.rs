//! `runner_authority` kind `qoder_hook_config`: Guard's hook groups in Qoder's
//! `settings.json`. Qoder reads the same Claude-shaped layout as Claude Code —
//! `hooks.<Event>` is a list of groups `{matcher?, hooks:[handler]}` and every
//! layer merges additively — so Guard installs a dedicated catch-all group per
//! event and never edits a group of the user's own.
//!
//! Python keeps the file reads, the path checks and the writes. It sends the
//! file text (`null` for an absent settings file) and gets back the whole new
//! text, rendered like `json.dumps(indent=2)` with every user object and its
//! key order kept:
//!
//! - `install` answers `{"text"}`, or `{"refusal": "not_object"}` for text that
//!   is not a JSON object;
//! - `uninstall` answers `{"text"}`, `null` when the file stays as it is.
//!
//! Guard's handler carries the managed marker as a trailing shell comment, so
//! Qoder runs the bounded hook command verbatim and a later install or
//! uninstall recognizes only Guard's own groups.

use serde_json::{json, Value};

use crate::pyjson::PyVal;
use crate::runner_authority_detector::args_object;
use crate::runner_authority_op::{KindResult, ERR_INVALID};
use crate::zcode_hook_settings::{lookup, remove_key, set_key, Dict};
use crate::zcode_hook_surface::{read_payload, render_file_over};

/// The marker that names a handler as Guard's own.
pub(crate) const MANAGED_MARKER: &str = "HOL_GUARD_MANAGED_QODER";

/// The events Guard installs: a catch-all `PreToolUse` that screens every tool
/// (including `Agent` and MCP tools), the `UserPromptSubmit` prompt gate, and a
/// passive `PostToolUse` audit callback.
const EVENTS: [&str; 3] = ["PreToolUse", "UserPromptSubmit", "PostToolUse"];

pub(crate) fn dispatch(args: &Value) -> KindResult {
    let map = args_object(args)?;
    let op = map.get("op").and_then(Value::as_str).ok_or(ERR_INVALID)?;
    let text = match map.get("text") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.as_str()),
        _ => return Err(ERR_INVALID),
    };
    match op {
        "install" => {
            if map.len() != 4 {
                return Err(ERR_INVALID);
            }
            let command = map
                .get("hook_command")
                .and_then(Value::as_str)
                .ok_or(ERR_INVALID)?;
            let timeout = map
                .get("timeout")
                .and_then(Value::as_u64)
                .filter(|timeout| *timeout > 0)
                .ok_or(ERR_INVALID)?;
            install(text, command, timeout)
        }
        "uninstall" => {
            if map.len() != 2 {
                return Err(ERR_INVALID);
            }
            uninstall(text)
        }
        _ => Err(ERR_INVALID),
    }
}

/// Whether a handler object's command is Guard's.
fn managed_handler(handler: &PyVal) -> bool {
    handler.as_dict().is_some()
        && handler
            .get("command")
            .and_then(PyVal::as_str)
            .is_some_and(is_managed)
}

/// `is_guard_managed_hook_command`: the marker riding in the command text.
pub(crate) fn is_managed(command: &str) -> bool {
    command.contains(MANAGED_MARKER)
}

/// Guard's handler for one event: the bounded hook command with the marker as
/// a trailing shell comment.
fn guard_handler(command: &str, timeout: u64) -> PyVal {
    PyVal::Dict(vec![
        ("type".to_owned(), PyVal::Str("command".to_owned())),
        (
            "command".to_owned(),
            PyVal::Str(format!("{command} # {MANAGED_MARKER}")),
        ),
        ("timeout".to_owned(), PyVal::Int(timeout.to_string())),
    ])
}

/// A catch-all group holding only Guard's handler.
fn guard_group(command: &str, timeout: u64) -> PyVal {
    PyVal::Dict(vec![(
        "hooks".to_owned(),
        PyVal::List(vec![guard_handler(command, timeout)]),
    )])
}

/// One event list with Guard's handlers pruned: a managed entry goes, an entry
/// left without a handler goes, and a mixed entry keeps only the user's own
/// handlers. Non-object entries stay.
fn prune(entries: &[PyVal]) -> Vec<PyVal> {
    let mut kept = Vec::new();
    for entry in entries {
        let Some(fields) = entry.as_dict() else {
            kept.push(entry.clone());
            continue;
        };
        if entry
            .get("command")
            .and_then(PyVal::as_str)
            .is_some_and(is_managed)
        {
            continue;
        }
        let Some(handlers) = entry.get("hooks").and_then(PyVal::as_list) else {
            kept.push(entry.clone());
            continue;
        };
        let own: Vec<PyVal> = handlers
            .iter()
            .filter(|handler| !managed_handler(handler))
            .cloned()
            .collect();
        if own.is_empty() {
            continue;
        }
        if own.len() == handlers.len() {
            kept.push(entry.clone());
        } else {
            let mut copy = fields.to_vec();
            set_key(&mut copy, "hooks", PyVal::List(own));
            kept.push(PyVal::Dict(copy));
        }
    }
    kept
}

/// The `hooks` mapping after install: each Guard event's list is pruned of
/// Guard's old handlers and then carries one fresh catch-all group.
fn install_hooks(hooks: &PyVal, command: &str, timeout: u64) -> Dict {
    let mut after = hooks.as_dict().unwrap_or_default().to_vec();
    for event in EVENTS {
        let entries = hooks
            .get(event)
            .and_then(PyVal::as_list)
            .unwrap_or_default();
        let mut plan = prune(entries);
        plan.push(guard_group(command, timeout));
        set_key(&mut after, event, PyVal::List(plan));
    }
    after
}

fn install(text: Option<&str>, command: &str, timeout: u64) -> KindResult {
    let (mut payload, lone) = match text {
        None => (Dict::new(), false),
        Some(text) if text.trim().is_empty() => (Dict::new(), false),
        Some(text) => match read_payload(text)? {
            Some(read) => read,
            None => return Ok(json!({ "refusal": "not_object" })),
        },
    };
    let hooks = match lookup(&payload, "hooks") {
        Some(hooks @ PyVal::Dict(_)) => hooks.clone(),
        _ => PyVal::Dict(Dict::new()),
    };
    let after = install_hooks(&hooks, command, timeout);
    set_key(&mut payload, "hooks", PyVal::Dict(after));
    Ok(json!({ "text": render_file_over(payload, lone, text)? }))
}

fn uninstall(text: Option<&str>) -> KindResult {
    let Some(text) = text else {
        return Ok(json!({ "text": Value::Null }));
    };
    let Some((mut payload, lone)) = read_payload(text)? else {
        return Ok(json!({ "text": Value::Null }));
    };
    let Some(hooks) = lookup(&payload, "hooks").filter(|hooks| hooks.as_dict().is_some()) else {
        return Ok(json!({ "text": Value::Null }));
    };
    let hooks = hooks.clone();
    let mut after = hooks.as_dict().unwrap_or_default().to_vec();
    for (event, entries) in hooks.as_dict().unwrap_or_default() {
        let Some(entries) = entries.as_list() else {
            continue;
        };
        let plan = prune(entries);
        if plan.is_empty() {
            remove_key(&mut after, event);
        } else {
            set_key(&mut after, event, PyVal::List(plan));
        }
    }
    let after = PyVal::Dict(after);
    if after.canonical_key() == hooks.canonical_key() {
        return Ok(json!({ "text": Value::Null }));
    }
    match after {
        PyVal::Dict(entries) if entries.is_empty() => remove_key(&mut payload, "hooks"),
        after => set_key(&mut payload, "hooks", after),
    }
    Ok(json!({ "text": render_file_over(payload, lone, Some(text))? }))
}
