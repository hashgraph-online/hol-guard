//! Adding one named stdio MCP server to an AI tool's settings text, for
//! `browser_driver_connect`. Split from `cloud_actions_host_config` as a
//! `#[path]` child module so it shares the editors that keep JSON layout and
//! TOML comments as they were.
//!
//! The rendering is read back and must differ from the old settings only by
//! the new entry; otherwise nothing is offered.

use serde_json::{Map, Value};

use super::{document, render_named_edit, servers, tool, Fields, Tool, EDIT_ERROR};

/// What adding a server would do to one settings text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerPlan {
    /// `create_file`, `add`, `repin`, `already_connected`, `conflict` or
    /// `unreadable`.
    pub(crate) action: &'static str,
    /// The entries that already launch this server, when `already_connected`.
    pub(crate) connected_as: Vec<String>,
    pub(crate) problem: Option<String>,
    /// Whether the entry in the way of a `conflict` is switched off.
    pub(crate) turned_off: bool,
    /// The whole settings text as it would be written, for `create_file`,
    /// `add` and `repin`.
    pub(crate) after: Option<String>,
    /// The entry as the AI tool would read it.
    pub(crate) entry: Value,
}

/// One server entry an AI tool starts.
pub(crate) struct ActiveServer {
    pub(crate) name: String,
    pub(crate) entry: Map<String, Value>,
    /// Whether the entry has exactly the keys Guard writes, so replacing it
    /// drops no setting of the person's.
    pub(crate) guard_keys: bool,
}

/// The entries in `text` that are not turned off; none for an AI tool Guard
/// does not edit or settings it cannot read.
pub(crate) fn active_servers(ai_tool: &str, text: &str) -> Vec<ActiveServer> {
    let Some(tool) = tool(ai_tool) else {
        return Vec::new();
    };
    let written = Fields::Bridge {
        command: String::new(),
        args: Vec::new(),
    }
    .wanted(tool);
    document(tool, text)
        .and_then(|document| servers(tool, &document))
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, entry)| !turned_off(entry))
        .filter_map(|(name, entry)| match entry {
            Value::Object(entry) => Some(ActiveServer {
                guard_keys: same_keys(&written, &entry),
                name,
                entry,
            }),
            _ => None,
        })
        .collect()
}

/// Whether `existing` has exactly the keys of the entry Guard writes.
fn same_keys(written: &Value, existing: &Map<String, Value>) -> bool {
    written.as_object().is_some_and(|written| {
        written.len() == existing.len() && written.keys().all(|key| existing.contains_key(key))
    })
}

/// The plan for adding `name` launching `command args`; `None` for an AI tool
/// Guard does not edit. `launches` says whether an existing entry already runs
/// the same server under any name.
pub(crate) fn plan_server_text(
    ai_tool: &str,
    before: Option<&str>,
    name: &str,
    command: &str,
    args: &[String],
    launches: &dyn Fn(&str, &Map<String, Value>) -> bool,
) -> Option<ServerPlan> {
    let tool = tool(ai_tool)?;
    let fields = Fields::Bridge {
        command: command.to_owned(),
        args: args.to_vec(),
    };
    let entry = fields.wanted(tool);
    let answer =
        |action: &'static str, problem: Option<String>, after: Option<String>| ServerPlan {
            action,
            connected_as: Vec::new(),
            turned_off: false,
            problem,
            after,
            entry: entry.clone(),
        };
    let Some(before) = before else {
        return Some(match render_named_edit(tool, "", name, &fields) {
            Ok(after) => answer("create_file", None, Some(after)),
            Err(problem) => answer("unreadable", Some(problem), None),
        });
    };
    let (old, present) = match document(tool, before)
        .and_then(|document| servers(tool, &document).map(|servers| (document, servers)))
    {
        Ok(read) => read,
        Err(problem) => return Some(answer("unreadable", Some(problem), None)),
    };
    let runs =
        |key: &String, entry: &Value| entry.as_object().is_some_and(|entry| launches(key, entry));
    let connected_as: Vec<String> = present
        .iter()
        .filter(|(key, entry)| runs(key, entry) && !turned_off(entry))
        .map(|(key, _)| key.clone())
        .collect();
    if !connected_as.is_empty() {
        let mut connected = answer("already_connected", None, None);
        connected.connected_as = connected_as;
        return Some(connected);
    }
    if let Some(existing) = present.get(name) {
        let problem = if runs(&name.to_owned(), existing) {
            format!(
                "An entry named {name} runs this server but is turned off. \
                 Turn it on in the settings file, then restart the AI tool."
            )
        } else {
            format!("An entry named {name} already exists with other settings.")
        };
        let mut conflict = answer("conflict", Some(problem), None);
        conflict.turned_off = turned_off(existing);
        return Some(conflict);
    }
    let rendered = render_named_edit(tool, before, name, &fields)
        .and_then(|after| only_added(tool, &old, &after, name, &entry).map(|()| after));
    Some(match rendered {
        Ok(after) => answer("add", None, Some(after)),
        Err(problem) => answer("unreadable", Some(problem), None),
    })
}

/// Replace the entry named `name` with one that runs `command` and `args`,
/// for a person re-pinning the driver Guard connected. Only an entry with
/// the same keys as the one Guard writes and that `replaceable` accepts is
/// replaced; `None` leaves the caller to plan an ordinary connect.
pub(crate) fn plan_server_replace(
    ai_tool: &str,
    before: &str,
    name: &str,
    command: &str,
    args: &[String],
    replaceable: &dyn Fn(&Map<String, Value>) -> bool,
) -> Option<ServerPlan> {
    let tool = tool(ai_tool)?;
    let fields = Fields::Bridge {
        command: command.to_owned(),
        args: args.to_vec(),
    };
    let entry = fields.wanted(tool);
    let (old, present) = document(tool, before)
        .and_then(|document| servers(tool, &document).map(|servers| (document, servers)))
        .ok()?;
    let existing = present.get(name)?.as_object()?;
    if !same_keys(&entry, existing)
        || !replaceable(existing)
        || Value::Object(existing.clone()) == entry
    {
        return None;
    }
    let rendered = render_named_edit(tool, before, name, &fields)
        .and_then(|after| only_replaced(tool, &old, &after, name, &entry).map(|()| after));
    Some(match rendered {
        Ok(after) => ServerPlan {
            action: "repin",
            connected_as: vec![name.to_owned()],
            turned_off: false,
            problem: None,
            after: Some(after),
            entry,
        },
        Err(problem) => ServerPlan {
            action: "unreadable",
            connected_as: Vec::new(),
            turned_off: false,
            problem: Some(problem),
            after: None,
            entry,
        },
    })
}

/// Refuse a rendering that changes anything but the replaced entry.
fn only_replaced(
    tool: &Tool,
    old: &Map<String, Value>,
    after: &str,
    name: &str,
    entry: &Value,
) -> Result<(), String> {
    let mut new = document(tool, after)?;
    let mut old = old.clone();
    let (Some(Value::Object(servers)), Some(Value::Object(old_servers))) =
        (new.get_mut(tool.table), old.get_mut(tool.table))
    else {
        return Err(EDIT_ERROR.to_owned());
    };
    if servers.remove(name).as_ref() != Some(entry) || old_servers.remove(name).is_none() {
        return Err(EDIT_ERROR.to_owned());
    }
    if new != old {
        return Err(EDIT_ERROR.to_owned());
    }
    Ok(())
}

/// Whether the AI tool skips this entry: Codex's `enabled = false`, or a
/// `disabled: true` some JSON settings use.
fn turned_off(entry: &Value) -> bool {
    entry.as_object().is_some_and(entry_turned_off)
}

/// [`turned_off`] for an entry already read as an object.
pub(crate) fn entry_turned_off(entry: &Map<String, Value>) -> bool {
    entry.get("enabled") == Some(&Value::Bool(false))
        || entry.get("disabled") == Some(&Value::Bool(true))
}

/// Check removal in reverse so a customized entry or any other change fails closed.
#[cfg(all(feature = "agent_network_mls", target_os = "macos"))]
pub(crate) fn remove_server_text(
    ai_tool: &str,
    current: &str,
    name: &str,
    expected: &Value,
) -> Option<String> {
    let tool = tool(ai_tool)?;
    let after = super::render_removal(tool, current, name, false).ok()?;
    let remaining = document(tool, &after).ok()?;
    only_added(tool, &remaining, current, name, expected).ok()?;
    Some(after)
}

/// Refuse a rendering that changes anything but the new entry.
fn only_added(
    tool: &Tool,
    old: &Map<String, Value>,
    after: &str,
    name: &str,
    entry: &Value,
) -> Result<(), String> {
    let mut new = document(tool, after)?;
    let Some(Value::Object(servers)) = new.get_mut(tool.table) else {
        return Err(EDIT_ERROR.to_owned());
    };
    if servers.remove(name).as_ref() != Some(entry) {
        return Err(EDIT_ERROR.to_owned());
    }
    if servers.is_empty() && !old.contains_key(tool.table) {
        new.remove(tool.table);
    }
    if new != *old {
        return Err(EDIT_ERROR.to_owned());
    }
    Ok(())
}

#[cfg(test)]
#[path = "cloud_actions_host_config_server_tests.rs"]
mod tests;
