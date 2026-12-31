//! The hook check of `hol-guard browser doctor`: whether the AI tool hands the
//! driver's tool calls to Guard before they run.
//!
//! A Guard handler somewhere in the settings is not enough. It has to be on
//! the event the tool raises before an MCP call, under a matcher that names
//! the driver's tools, and nothing may turn it off.

use std::fs;
use std::path::{Path, PathBuf};

use guard_command::browser_first_party_drivers::first_party_browser_drivers;
use regex::Regex;

use super::{fail, label, pass, Check};
use crate::browser_driver_connect::{Driver, Environment};
use crate::hook_removal_prune::{prune_guard_hooks, table_value};
use crate::pyjson::PyVal;

/// The largest hook settings file read, in bytes.
const MAX_HOOK_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// What stands between the driver's calls and Guard.
#[derive(Debug, PartialEq)]
pub(crate) enum Gap {
    /// The hooks could not be checked, which proves nothing.
    Unknown,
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

/// When the files the AI tool reads its hooks from last changed; `None` when it has none here. Cursor
/// keeps its browser connections in a file of their own, which counts as well.
pub(crate) fn changed_unix(environment: &Environment, harness: &str) -> Option<i64> {
    let mut files = hook_files(environment, harness);
    if harness == "cursor" {
        files.push(environment.home.join(".cursor").join("mcp.json"));
    }
    files
        .iter()
        .filter_map(|path| fs::metadata(path).ok()?.modified().ok())
        .filter_map(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
        .filter_map(|age| i64::try_from(age.as_secs()).ok())
        .max()
}

/// Whether the AI tool has a settings folder here, so it is one the person uses.
pub(crate) fn settings_here(environment: &Environment, harness: &str) -> bool {
    hook_files(environment, harness)
        .iter()
        .any(|path| path.parent().is_some_and(Path::is_dir))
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

/// The settings an organization puts above the person's own, with where they are.
fn managed_settings(environment: &Environment) -> Option<(PathBuf, PyVal)> {
    // Tests must not read the policy of the machine they run on.
    #[cfg(test)]
    let path = PathBuf::from(
        environment
            .variables
            .get("HOL_GUARD_TEST_CLAUDE_MANAGED_SETTINGS")?,
    );
    #[cfg(not(test))]
    let path = if cfg!(windows) {
        let folder = environment.variables.get("ProgramFiles");
        let folder = folder.filter(|value| !value.is_empty());
        PathBuf::from(folder.map_or("C:\\Program Files", String::as_str))
            .join("ClaudeCode")
            .join("managed-settings.json")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/ClaudeCode/managed-settings.json")
    } else {
        PathBuf::from("/etc/claude-code/managed-settings.json")
    };
    let settings = read(&path)?;
    Some((path, settings))
}

/// The hook settings the AI tool runs, and the switch that keeps the others from running.
fn active_settings(
    environment: &Environment,
    harness: &str,
) -> (Vec<(PathBuf, PyVal)>, Option<Gap>) {
    let mut settings: Vec<(PathBuf, PyVal)> = hook_files(environment, harness)
        .into_iter()
        .filter_map(|path| read(&path).map(|settings| (path, settings)))
        .collect();
    let switched = settings.iter().find_map(|(path, settings)| {
        off_switch(harness, settings).map(|switch| Gap::Off(path.clone(), switch))
    });
    let managed = (harness == "claude-code")
        .then(|| managed_settings(environment))
        .flatten();
    let Some((path, managed)) = managed else {
        if switched.is_some() {
            settings.clear();
        }
        return (settings, switched);
    };
    let set = |name: &str| match managed.get(name) {
        Some(PyVal::Bool(value)) => Some(*value),
        _ => None,
    };
    if set("disableAllHooks") == Some(true) {
        return (Vec::new(), Some(Gap::Off(path, "disableAllHooks")));
    }
    // The person's own switch stops their own hooks, never the organization's, and an
    // organization that sets it to off decides for them.
    let off = if set("allowManagedHooksOnly") == Some(true) {
        Some(Gap::Off(path.clone(), "allowManagedHooksOnly"))
    } else {
        switched.filter(|_| set("disableAllHooks").is_none())
    };
    if off.is_some() {
        settings.clear();
    }
    settings.push((path, managed));
    (settings, off)
}

/// The names the AI tool gives the driver's tools, every one its profile lists. A matcher that
/// names only some of them leaves the rest unreviewed.
pub(crate) fn tool_names(driver: &str, server: &str) -> Vec<String> {
    first_party_browser_drivers()
        .iter()
        .filter(|profile| profile.id == driver)
        .flat_map(|profile| profile.tools.keys())
        .map(|tool| format!("mcp__{server}__{tool}"))
        .collect()
}

/// Which of the driver's tools a group's matcher takes.
enum Reach {
    Nothing,
    Everything,
    Matching(Regex),
}

impl Reach {
    fn takes(&self, tool: &str) -> bool {
        match self {
            Self::Nothing => false,
            Self::Everything => true,
            Self::Matching(regex) => regex.is_match(tool),
        }
    }
}

fn reach(harness: &str, matcher: Option<&PyVal>) -> Reach {
    let pattern = match matcher {
        None | Some(PyVal::Null) => return Reach::Everything,
        Some(PyVal::Str(pattern)) => pattern.trim(),
        Some(_) => return Reach::Nothing,
    };
    // Cursor raises this event for MCP calls alone and Guard writes no matcher on it.
    if pattern.is_empty() || pattern == "*" || harness == "cursor" {
        return Reach::Everything;
    }
    // Claude Code matches the whole tool name; Codex matches anywhere in it.
    let pattern = if harness == "claude-code" {
        format!("^(?:{pattern})$")
    } else {
        pattern.to_owned()
    };
    Regex::new(&pattern).map_or(Reach::Nothing, Reach::Matching)
}

fn turned_off(entry: &PyVal) -> bool {
    matches!(entry.get("enabled"), Some(PyVal::Bool(false)))
        || matches!(entry.get("disabled"), Some(PyVal::Bool(true)))
}

/// Whether the AI tool starts this handler without waiting for it, so the call runs before the
/// handler can answer.
fn runs_in_background(handler: &PyVal) -> bool {
    ["async", "asyncRewake"]
        .iter()
        .any(|key| matches!(handler.get(key), Some(PyVal::Bool(true))))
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

/// The tools one group of an event hands to a handler of Guard's that answers before the call
/// runs and is not turned off.
fn group_reach(harness: &str, group: &PyVal, off: &[&str]) -> Reach {
    if turned_off(group) {
        return Reach::Nothing;
    }
    let handlers = match group.get("hooks") {
        Some(PyVal::List(handlers)) => handlers.as_slice(),
        _ => std::slice::from_ref(group),
    };
    let answers = handlers.iter().enumerate().any(|(at, handler)| {
        !off.contains(&at.to_string().as_str())
            && !turned_off(handler)
            && !runs_in_background(handler)
            && is_guard(handler)
    });
    if answers {
        reach(harness, group.get("matcher"))
    } else {
        Reach::Nothing
    }
}

/// The first thing that keeps the calls of `tools` from Guard, when there is one. `tools` are the
/// names the AI tool gives them.
pub(crate) fn gap(environment: &Environment, harness: &str, tools: &[String]) -> Option<Gap> {
    let (settings, off) = active_settings(environment, harness);
    // The AI tool runs every group that matches, so groups that each take some of the tools
    // cover them together.
    let covered = |event: &str| {
        let mut reaches = Vec::new();
        for (path, file) in &settings {
            let groups = file.get("hooks").and_then(|hooks| hooks.get(event));
            let Some(PyVal::List(groups)) = groups else {
                continue;
            };
            let disabled = if harness == "codex" {
                codex_disabled(&settings, path)
            } else {
                Vec::new()
            };
            reaches.extend(groups.iter().enumerate().map(|(at, group)| {
                let prefix = format!("{at}:");
                let off: Vec<&str> = disabled
                    .iter()
                    .filter_map(|place| place.strip_prefix(&prefix))
                    .collect();
                group_reach(harness, group, &off)
            }));
        }
        tools
            .iter()
            .all(|tool| reaches.iter().any(|reach| reach.takes(tool)))
            && reaches.iter().any(|reach| !matches!(reach, Reach::Nothing))
    };
    events(harness)
        .iter()
        .find(|event| !covered(event))
        .map(|event| off.unwrap_or(Gap::Event(event)))
}

/// Whether Guard's hooks see the calls of `driver`, connected as `servers`.
pub(super) fn check(
    environment: &Environment,
    harness: &str,
    driver: &Driver,
    servers: &[String],
) -> Check {
    let tool = label(harness);
    let tools: Vec<String> = servers
        .iter()
        .flat_map(|server| tool_names(driver.id, server))
        .collect();
    match gap(environment, harness, &tools) {
        None => pass(
            "hooks",
            format!("Guard's hooks are installed in {tool}, so it reviews the driver's tool calls."),
        ),
        Some(Gap::Unknown) => fail(
            "hooks",
            format!("Guard could not check its hooks in {tool}."),
            format!("Run `hol-guard install {harness}`."),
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
