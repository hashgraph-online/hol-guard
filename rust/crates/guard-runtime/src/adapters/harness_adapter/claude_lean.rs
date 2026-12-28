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

use super::files::{self, Object};
use crate::pyjson::PyVal;

#[path = "claude_lean_pick.rs"]
mod pick;
#[path = "claude_lean_switch.rs"]
mod switch;
#[path = "claude_lean_text.rs"]
mod text;

pub(crate) use switch::dispatch;

const SCHEMA: &str = "guard-claude-lean-sessions.v1";
const RECORD_NAME: &str = "claude-lean-sessions.json";
const WINDOW_KEY: &str = "autoCompactWindow";
const PERCENT_KEY: &str = "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE";
/// Claude Code sums up at this share of what the window leaves for input.
const PERCENT: &str = "60";
/// Tokens of the window Claude Code keeps free for its answer.
const ANSWER_ROOM: u64 = 20_000;
/// The tools whose work runs in sub-agents.
const SUBAGENT_TOOLS: [&str; 2] = ["Agent", "Workflow"];

/// What Guard wrote to one settings file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Record {
    settings: String,
    window: u64,
    denied: Vec<String>,
}

impl Record {
    fn for_limit(settings: &Path, limit: u64) -> Self {
        Self {
            settings: settings.to_string_lossy().into_owned(),
            window: (limit * 100).div_ceil(60) + ANSWER_ROOM,
            denied: Vec::new(),
        }
    }

    /// The record for `settings`, if Guard's home holds a readable one.
    pub(super) fn read(guard_home: &Path, settings: &Path) -> Option<Self> {
        let bytes = fs::read(record_path(guard_home)).ok()?;
        let record: Value = serde_json::from_slice(&bytes).ok()?;
        let found = Self {
            settings: record.get("settings_path")?.as_str()?.to_owned(),
            window: record.get("window")?.as_u64()?,
            denied: record
                .get("denied_tools")?
                .as_array()?
                .iter()
                .map(|tool| tool.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
        };
        let recorded = Path::new(&found.settings);
        let same = recorded == settings
            || matches!((fs::canonicalize(recorded), fs::canonicalize(settings)),
                (Ok(recorded), Ok(settings)) if recorded == settings);
        same.then_some(found)
    }

    fn text(&self) -> String {
        format!(
            "{}\n",
            json!({
                "settings_path": self.settings,
                "window": self.window,
                "denied_tools": self.denied,
            })
        )
    }
}

pub(super) fn record_path(guard_home: &Path) -> PathBuf {
    guard_home.join(RECORD_NAME)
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

/// Writes the limit, and denies the sub-agent tools the user does not
/// already deny. The answer is what Guard may take back later.
fn turn_on(settings: &mut Object, mut record: Record, subagents: bool) -> Record {
    settings.set(WINDOW_KEY, number(record.window));
    let mut env = section(settings, "env").cloned().unwrap_or_default();
    put(&mut env, PERCENT_KEY, files::text(PERCENT));
    settings.set("env", PyVal::Dict(env));
    if !subagents {
        let mut permissions = section(settings, "permissions")
            .cloned()
            .unwrap_or_default();
        let mut deny = list(&permissions, "deny");
        for tool in SUBAGENT_TOOLS {
            if !deny.contains(&files::text(tool)) {
                deny.push(files::text(tool));
                record.denied.push(tool.to_owned());
            }
        }
        put(&mut permissions, "deny", PyVal::List(deny));
        settings.set("permissions", PyVal::Dict(permissions));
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
            put_section(settings, "env", env);
            changed = true;
        }
    }
    if let Some(mut permissions) = section(settings, "permissions").cloned() {
        let deny = list(&permissions, "deny");
        let kept: Vec<PyVal> = deny
            .iter()
            .filter(|rule| !matches!(rule, PyVal::Str(rule) if record.denied.contains(rule)))
            .cloned()
            .collect();
        if kept.len() != deny.len() {
            if kept.is_empty() {
                permissions.retain(|(key, _)| key != "deny");
            } else {
                put(&mut permissions, "deny", PyVal::List(kept));
            }
            put_section(settings, "permissions", permissions);
            changed = true;
        }
    }
    changed
}

/// The switch as the command prints it. `subagents` is false only when
/// Guard's own rules turned them off.
fn view(settings: &Object, path: &Path, record: Option<&Record>) -> Value {
    let state = state(settings, record);
    let on = record.filter(|_| state == State::On);
    let deny = section(settings, "permissions").map_or_else(Vec::new, |found| list(found, "deny"));
    let denied = |record: &Record| {
        !record.denied.is_empty()
            && record
                .denied
                .iter()
                .all(|tool| deny.contains(&files::text(tool.as_str())))
    };
    json!({
        "schema": SCHEMA,
        "state": match state {
            State::Off => "off",
            State::On => "on",
            State::Yours => "yours",
        },
        "limit": on.map(|record| record.window.saturating_sub(ANSWER_ROOM) * 60 / 100),
        "subagents": !on.is_some_and(denied),
        "config_path": path.to_string_lossy(),
    })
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

fn put(entries: &mut Vec<(String, PyVal)>, key: &str, value: PyVal) {
    match entries.iter_mut().find(|(name, _)| name == key) {
        Some((_, slot)) => *slot = value,
        None => entries.push((key.to_owned(), value)),
    }
}

/// Puts a section back, or drops it once nothing is left in it.
fn put_section(settings: &mut Object, key: &str, entries: Vec<(String, PyVal)>) {
    if entries.is_empty() {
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
