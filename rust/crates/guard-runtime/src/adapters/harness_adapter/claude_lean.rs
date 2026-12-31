//! Lean sessions for Claude Code: a smaller point at which it sums up a long
//! session, and optionally no sub-agents, written to the user's
//! `settings.json` for `hol-guard context lean --app claude-code`.
//!
//! Claude Code sends the whole session with every request, so a long session
//! costs less when older turns are summed up sooner. Guard records what it
//! wrote and only ever takes back exactly that: a limit or a denied tool the
//! user set stays as it is. While the switch is on, the SessionStart hook
//! gives a session back what its summary can lose (`claude_compact_note`).

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::files::{self, Doc, Object};
use crate::pyjson::PyVal;

#[path = "claude_lean_pick.rs"]
mod pick;
#[path = "claude_lean_switch.rs"]
mod switch;
#[path = "claude_lean_text.rs"]
mod text;

pub(crate) use switch::dispatch;
#[cfg(test)]
pub(super) use switch::off_order;

const SCHEMA: &str = "guard-claude-lean-sessions.v1";
const RECORD_NAME: &str = "claude-lean-sessions.json";
const WINDOW_KEY: &str = "autoCompactWindow";
const PERCENT_KEY: &str = "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE";
/// Claude Code sums up at this share of what the window leaves for input.
const PERCENT: &str = "60";
/// Tokens of the window Claude Code keeps free for its answer.
const ANSWER_ROOM: u64 = 20_000;
/// The tools whose work runs in sub-agents.
const SUBAGENT_TOOLS: [&str; 2] = [AGENT_TOOL, WORKFLOW_TOOL];
const AGENT_TOOL: &str = "Agent";
/// Its description is the largest of all tools.
const WORKFLOW_TOOL: &str = "Workflow";
const DENY: &str = "permissions.deny";

/// What Guard wrote to one settings file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Record {
    settings: String,
    window: u64,
    denied: Vec<String>,
    /// The sections that were not there before.
    created: Vec<String>,
}

impl Record {
    fn for_limit(settings: &Path, limit: u64) -> Self {
        Self {
            settings: settings.to_string_lossy().into_owned(),
            window: (limit * 100).div_ceil(60) + ANSWER_ROOM,
            denied: Vec::new(),
            created: Vec::new(),
        }
    }

    /// The record for `settings`, if Guard's home holds a readable one.
    pub(super) fn read(guard_home: &Path, settings: &Path) -> Option<Self> {
        Self::stored(guard_home).filter(|record| record.names(settings))
    }

    fn stored(guard_home: &Path) -> Option<Self> {
        let bytes = fs::read(record_path(guard_home)).ok()?;
        let record: Value = serde_json::from_slice(&bytes).ok()?;
        let names = |key: &str| -> Option<Vec<String>> {
            record
                .get(key)?
                .as_array()?
                .iter()
                .map(|name| name.as_str().map(str::to_owned))
                .collect()
        };
        Some(Self {
            settings: record.get("settings_path")?.as_str()?.to_owned(),
            window: record.get("window")?.as_u64()?,
            denied: names("denied_tools")?,
            created: names("created")?,
        })
    }

    fn names(&self, settings: &Path) -> bool {
        let recorded = Path::new(&self.settings);
        recorded == settings
            || matches!((fs::canonicalize(recorded), fs::canonicalize(settings)),
                (Ok(recorded), Ok(settings)) if recorded == settings)
    }

    fn created(&mut self, section: &str, there: bool) {
        if !there {
            self.created.push(section.to_owned());
        }
    }

    fn text(&self) -> String {
        format!(
            "{}\n",
            json!({
                "settings_path": self.settings,
                "window": self.window,
                "denied_tools": self.denied,
                "created": self.created,
            })
        )
    }
}

pub(super) fn record_path(guard_home: &Path) -> PathBuf {
    guard_home.join(RECORD_NAME)
}

/// Whether uninstalling Guard from `settings` ends the record's use: one that
/// names the settings of another home still has to be taken back there.
pub(super) fn record_ends_with(guard_home: &Path, settings: &Path) -> bool {
    record_path(guard_home).exists()
        && Record::stored(guard_home).is_none_or(|record| record.names(settings))
}

/// Whether another home that shares `guard_home` still has settings Guard
/// wrote, or settings that cannot be read to tell.
fn on_elsewhere(guard_home: &Path, settings: &Path) -> bool {
    let Some(record) = Record::stored(guard_home).filter(|record| !record.names(settings)) else {
        return false;
    };
    match fs::read_to_string(&record.settings) {
        Ok(text) => match Object::parse(&text) {
            Some(Ok(mut other)) => turn_off(&mut other, &record),
            _ => true,
        },
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Off,
    On,
    /// A limit Guard did not write, or one changed since.
    Yours,
}

fn state(settings: &Object, record: Option<&Record>) -> State {
    let window = entry(&settings.entries, WINDOW_KEY);
    let percent = section(settings, "env").and_then(|env| entry(env, PERCENT_KEY));
    match (window, percent, record) {
        (None, None, _) => State::Off,
        (Some(window), Some(percent), Some(record))
            if *window == number(record.window) && *percent == files::text(PERCENT) =>
        {
            State::On
        }
        _ => State::Yours,
    }
}

/// Whether Guard's switch is on in the settings of the session's home.
pub(crate) fn is_on(guard_home: &Path, settings: &Path) -> bool {
    let Some(record) = Record::read(guard_home, settings) else {
        return false;
    };
    let text = fs::read_to_string(settings).unwrap_or_default();
    matches!(Object::parse(&text), Some(Ok(settings))
        if state(&settings, Some(&record)) == State::On)
}

/// Writes the limit, and denies those of `tools` the user does not already
/// deny. The answer is what Guard may take back later.
fn turn_on(settings: &mut Object, mut record: Record, tools: &[&str]) -> Record {
    settings.set(WINDOW_KEY, number(record.window));
    let env = section(settings, "env").cloned();
    record.created("env", env.is_some());
    let mut env = Doc(env.unwrap_or_default());
    env.set(PERCENT_KEY, files::text(PERCENT));
    settings.set("env", env.value());
    if !tools.is_empty() {
        let permissions = section(settings, "permissions").cloned();
        record.created("permissions", permissions.is_some());
        let mut permissions = Doc(permissions.unwrap_or_default());
        record.created(DENY, entry(&permissions.0, "deny").is_some());
        let mut deny = list(&permissions.0, "deny");
        for tool in tools {
            if !deny.contains(&files::text(*tool)) {
                deny.push(files::text(*tool));
                record.denied.push((*tool).to_owned());
            }
        }
        permissions.set("deny", PyVal::List(deny));
        settings.set("permissions", permissions.value());
    }
    record
}

/// Takes back what `record` says Guard wrote, where it still stands.
/// Whether anything was there to take back.
pub(super) fn turn_off(settings: &mut Object, record: &Record) -> bool {
    let mut changed = false;
    if entry(&settings.entries, WINDOW_KEY) == Some(&number(record.window)) {
        settings.entries.retain(|(key, _)| key != WINDOW_KEY);
        changed = true;
    }
    if let Some(mut env) = section(settings, "env").cloned() {
        if entry(&env, PERCENT_KEY) == Some(&files::text(PERCENT)) {
            env.retain(|(key, _)| key != PERCENT_KEY);
            put_section(settings, "env", env, record);
            changed = true;
        }
    }
    if let Some(permissions) = section(settings, "permissions").cloned() {
        let mut permissions = Doc(permissions);
        let deny = list(&permissions.0, "deny");
        let kept: Vec<PyVal> = deny
            .iter()
            .filter(|rule| !matches!(rule, PyVal::Str(rule) if record.denied.contains(rule)))
            .cloned()
            .collect();
        if kept.len() != deny.len() {
            if kept.is_empty() && record.created.iter().any(|name| name == DENY) {
                permissions.0.retain(|(key, _)| key != "deny");
            } else {
                permissions.set("deny", PyVal::List(kept));
            }
            put_section(settings, "permissions", permissions.0, record);
            changed = true;
        }
    }
    changed
}

/// The switch as the command prints it. `subagents` is false when the
/// settings deny the Agent tool, `workflows` when they deny the Workflow
/// tool, whoever wrote the rules.
fn view(settings: &Object, path: &Path, record: Option<&Record>) -> Value {
    let state = state(settings, record);
    let on = record.filter(|_| state == State::On);
    let deny = section(settings, "permissions").map_or_else(Vec::new, |found| list(found, "deny"));
    let denied = |tool: &str| {
        deny.iter()
            .any(|rule| matches!(rule, PyVal::Str(rule) if names_tool(rule, tool)))
    };
    json!({
        "schema": SCHEMA,
        "state": match state {
            State::Off => "off",
            State::On => "on",
            State::Yours => "yours",
        },
        "limit": on.map(|record| record.window.saturating_sub(ANSWER_ROOM) * 60 / 100),
        "subagents": !denied(AGENT_TOOL),
        "workflows": !denied(WORKFLOW_TOOL),
        "config_path": path.to_string_lossy(),
    })
}

/// Whether a deny rule takes the whole tool away. Claude Code reads `*` in the
/// tool's name; a rule with a specifier, `Agent(Explore)`, leaves the tool.
fn names_tool(rule: &str, tool: &str) -> bool {
    let Some((start, rest)) = rule.split_once('*') else {
        return rule == tool;
    };
    let Some(mut left) = tool.strip_prefix(start) else {
        return false;
    };
    let mut parts: Vec<&str> = rest.split('*').collect();
    let end = parts.pop().unwrap_or_default();
    for part in parts {
        let Some(at) = left.find(part) else {
            return false;
        };
        left = &left[at + part.len()..];
    }
    left.ends_with(end)
}

fn number(value: u64) -> PyVal {
    PyVal::Int(value.to_string())
}

fn entry<'a>(entries: &'a [(String, PyVal)], key: &str) -> Option<&'a PyVal> {
    entries
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn section<'a>(settings: &'a Object, key: &str) -> Option<&'a Vec<(String, PyVal)>> {
    match entry(&settings.entries, key) {
        Some(PyVal::Dict(entries)) => Some(entries),
        _ => None,
    }
}

fn list(entries: &[(String, PyVal)], key: &str) -> Vec<PyVal> {
    match entry(entries, key) {
        Some(PyVal::List(items)) => items.clone(),
        _ => Vec::new(),
    }
}

/// Puts a section back, or drops one Guard made once nothing is left in it.
fn put_section(settings: &mut Object, key: &str, entries: Vec<(String, PyVal)>, record: &Record) {
    if entries.is_empty() && record.created.iter().any(|name| name == key) {
        settings.entries.retain(|(name, _)| name != key);
    } else {
        settings.set(key, PyVal::Dict(entries));
    }
}

/// Whether the parts the switch edits have the shape Claude Code reads. An
/// odd one is left for the user to look at instead of being replaced.
fn editable(settings: &Object) -> bool {
    let object = |key: &str| matches!(entry(&settings.entries, key), None | Some(PyVal::Dict(_)));
    let deny = section(settings, "permissions").and_then(|found| entry(found, "deny"));
    object("env") && object("permissions") && matches!(deny, None | Some(PyVal::List(_)))
}
