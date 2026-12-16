//! The hook check of `hol-guard browser doctor`: whether the AI tool hands the
//! driver's tool calls to Guard before they run.
//!
//! A Guard handler somewhere in the settings is not enough. It has to be on
//! the event the tool raises before an MCP call, under a matcher that names
//! the driver's tools, and nothing may turn it off.

use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

use super::{fail, label, pass, Check};
use crate::browser_driver_connect::{Driver, Environment};
use crate::hook_removal_prune::{prune_guard_hooks, table_value};
use crate::pyjson::PyVal;

/// The largest hook settings file read, in bytes.
const MAX_HOOK_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// What stands between the driver's calls and Guard.
#[derive(Debug, PartialEq)]
enum Gap {
    /// No handler of Guard's covers the driver's tools on this event.
    Event(&'static str),
    /// The settings in this file turn the tool's hooks off.
    Off(PathBuf, &'static str),
}

/// The events an AI tool raises before an MCP call that Guard must answer.
fn events(harness: &str) -> &'static [&'static str] {
    match harness {
        "claude-code" => &["PreToolUse", "PermissionRequest"],
        "cursor" => &["beforeMCPExecution"],
        _ => &["PreToolUse"],
    }
}

/// The files the AI tool reads its hooks from.
fn hook_files(environment: &Environment, harness: &str) -> Vec<PathBuf> {
    let folder = |name: &str, fallback: &str| {
        environment
            .variables
            .get(name)
            .filter(|value| !value.is_empty())
            .map_or_else(|| environment.home.join(fallback), PathBuf::from)
    };
    match harness {
        "claude-code" => vec![folder("CLAUDE_CONFIG_DIR", ".claude").join("settings.json")],
        "codex" => {
            let folder = folder("CODEX_HOME", ".codex");
            vec![folder.join("hooks.json"), folder.join("config.toml")]
        }
        "cursor" => vec![environment.home.join(".cursor").join("hooks.json")],
        _ => Vec::new(),
    }
}

/// The settings in `path`; `None` when the file is missing, too large or does
/// not parse, so it installs nothing.
fn read(path: &Path) -> Option<PyVal> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_HOOK_FILE_BYTES {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    if path
        .extension()
        .is_some_and(|extension| extension == "toml")
    {
        let document = text.parse::<toml_edit::DocumentMut>().ok()?;
        return Some(table_value(document.as_table()));
    }
    crate::pyjson::parse(&text).ok()
}

/// The switch in these settings that turns every hook off.
fn off_switch(harness: &str, settings: &PyVal) -> Option<&'static str> {
    match harness {
        "claude-code" => matches!(settings.get("disableAllHooks"), Some(PyVal::Bool(true)))
            .then_some("disableAllHooks"),
        "codex" => matches!(
            settings
                .get("features")
                .and_then(|features| features.get("hooks")),
            Some(PyVal::Bool(false))
        )
        .then_some("features.hooks = false"),
        _ => None,
    }
}

/// The names the AI tool gives two of the driver's tools. A matcher that names
/// only some of them leaves the rest unreviewed.
fn tool_names(driver: &Driver, server: &str) -> [String; 2] {
    let tools = if driver.package() == "chrome-devtools-mcp" {
        ["navigate_page", "click"]
    } else {
        ["browser_navigate", "browser_click"]
    };
    tools.map(|tool| format!("mcp__{server}__{tool}"))
}

/// Whether a group's matcher takes every one of `tools`.
fn matches_tools(harness: &str, matcher: Option<&PyVal>, tools: &[String]) -> bool {
    let pattern = match matcher {
        None | Some(PyVal::Null) => return true,
        Some(PyVal::Str(pattern)) => pattern.trim(),
        Some(_) => return false,
    };
    // Cursor raises this event for MCP calls alone and Guard writes no matcher on it.
    if pattern.is_empty() || pattern == "*" || harness == "cursor" {
        return true;
    }
    // Claude Code matches the whole tool name; Codex matches anywhere in it.
    let pattern = if harness == "claude-code" {
        format!("^(?:{pattern})$")
    } else {
        pattern.to_owned()
    };
    Regex::new(&pattern).is_ok_and(|regex| tools.iter().all(|tool| regex.is_match(tool)))
}

fn turned_off(entry: &PyVal) -> bool {
    matches!(entry.get("enabled"), Some(PyVal::Bool(false)))
        || matches!(entry.get("disabled"), Some(PyVal::Bool(true)))
}

fn is_guard(handler: &PyVal) -> bool {
    let hooks = PyVal::List(vec![handler.clone()]);
    prune_guard_hooks(&PyVal::Dict(vec![("hooks".to_owned(), hooks)])).is_some()
}

/// The `group:handler` places Codex has turned off for `path`, from every
/// `[hooks.state]` table in `settings`.
fn codex_disabled(settings: &[(PathBuf, PyVal)], path: &Path) -> Vec<String> {
    let same_file = |named: &str| {
        let named = Path::new(named);
        named == path
            || matches!((fs::canonicalize(named), fs::canonicalize(path)),
                (Ok(left), Ok(right)) if left == right)
    };
    let mut places = Vec::new();
    for (_, settings) in settings {
        let state = settings.get("hooks").and_then(|hooks| hooks.get("state"));
        let Some(PyVal::Dict(state)) = state else {
            continue;
        };
        for (key, entry) in state {
            let Some((named, place)) = key.split_once(":pre_tool_use:") else {
                continue;
            };
            if turned_off(entry) && same_file(named) {
                places.push(place.to_owned());
            }
        }
    }
    places
}

/// Whether one group of an event hands `tools` to a handler of Guard's that
/// is not turned off.
fn group_covers(harness: &str, group: &PyVal, tools: &[String], off: &[&str]) -> bool {
    if turned_off(group) || !matches_tools(harness, group.get("matcher"), tools) {
        return false;
    }
    let handlers = match group.get("hooks") {
        Some(PyVal::List(handlers)) => handlers.as_slice(),
        _ => std::slice::from_ref(group),
    };
    handlers.iter().enumerate().any(|(at, handler)| {
        !off.contains(&at.to_string().as_str()) && !turned_off(handler) && is_guard(handler)
    })
}

/// The first thing that keeps the driver's calls from Guard, when there is one.
fn gap(
    environment: &Environment,
    harness: &str,
    driver: &Driver,
    servers: &[String],
) -> Option<Gap> {
    let settings: Vec<(PathBuf, PyVal)> = hook_files(environment, harness)
        .into_iter()
        .filter_map(|path| read(&path).map(|settings| (path, settings)))
        .collect();
    for (path, settings) in &settings {
        if let Some(switch) = off_switch(harness, settings) {
            return Some(Gap::Off(path.clone(), switch));
        }
    }
    let tools: Vec<String> = servers
        .iter()
        .flat_map(|server| tool_names(driver, server))
        .collect();
    let covered = |event: &str| {
        settings.iter().any(|(path, file)| {
            let groups = file.get("hooks").and_then(|hooks| hooks.get(event));
            let Some(PyVal::List(groups)) = groups else {
                return false;
            };
            let disabled = if harness == "codex" {
                codex_disabled(&settings, path)
            } else {
                Vec::new()
            };
            groups.iter().enumerate().any(|(at, group)| {
                let prefix = format!("{at}:");
                let off: Vec<&str> = disabled
                    .iter()
                    .filter_map(|place| place.strip_prefix(&prefix))
                    .collect();
                group_covers(harness, group, &tools, &off)
            })
        })
    };
    events(harness)
        .iter()
        .find(|event| !covered(event))
        .map(|event| Gap::Event(event))
}

/// Whether Guard's hooks see the calls of `driver`, connected as `servers`.
pub(super) fn check(
    environment: &Environment,
    harness: &str,
    driver: &Driver,
    servers: &[String],
) -> Check {
    let tool = label(harness);
    match gap(environment, harness, driver, servers) {
        None => pass(
            "hooks",
            format!("Guard's hooks are installed in {tool}, so it reviews the driver's tool calls."),
        ),
        Some(Gap::Event(event)) => fail(
            "hooks",
            format!(
                "No active {event} hook of Guard's in {tool} covers the driver's tools, so their calls are not reviewed."
            ),
            format!("Run `hol-guard install {harness}`."),
        ),
        Some(Gap::Off(path, switch)) => fail(
            "hooks",
            format!(
                "{} sets {switch}, so {tool} runs none of Guard's hooks and the driver's tool calls are not reviewed.",
                path.display()
            ),
            format!("Remove {switch} from that file, then restart {tool}."),
        ),
    }
}

#[cfg(test)]
#[path = "browser_doctor_hooks_tests.rs"]
mod tests;
