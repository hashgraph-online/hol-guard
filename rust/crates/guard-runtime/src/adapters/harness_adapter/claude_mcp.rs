//! Guard's relay in front of the browser drivers in Claude Code's user scope.
//!
//! Claude Code keeps those servers in the same file as its running state, so Guard never writes
//! that file. Every change goes through Claude Code's own `mcp remove` and `mcp add-json`. The
//! original entry is kept in Guard's folder first and comes back on uninstall, or at once when a
//! step fails. Servers from projects, single folders and plugins stay as they are and are named.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::cline::{runtime, state_text, write_file};
use super::{path_text, proxy_launch, Ctx, Failure, Step};
use crate::claude_direct_browsers::{self as direct, PROXY};
use crate::claude_mcp_commands::{
    self as commands, guards_variable, plain, plain_name, text, Commands, Entry, Stopped,
};
use crate::hook_env_stamp::set_member;
use crate::pyjson::{self, PyVal};

const RESTART: &str = "Restart Claude Code to use the protected browser.";

/// Put the relay in front of each known browser driver, or refresh a launch an older Guard wrote.
/// The answer is what the person should read; the install itself never fails here.
pub(super) fn route(ctx: &Ctx) -> Vec<String> {
    let mut notes = Vec::new();
    let mut connected = Vec::new();
    for (name, current) in servers(ctx) {
        match connect(ctx, &name, &current) {
            Ok(true) => connected.push(name),
            Ok(false) => {}
            Err(failure) => notes.push(format!(
                "The browser server {name} still starts without Guard: {}",
                reason(failure)
            )),
        }
    }
    if !connected.is_empty() {
        notes.push(format!(
            "Guard now checks each step of: {}. {RESTART}",
            connected.join(", ")
        ));
    }
    let outside = direct::outside(
        &ctx.home,
        ctx.env("CLAUDE_CONFIG_DIR").map(Path::new),
        ctx.cwd.as_deref(),
    );
    if !outside.is_empty() {
        notes.push(format!(
            "These browser servers start outside Guard's connection: {}. Guard's hooks still \
             check them.",
            direct::named(&outside)
        ));
    }
    notes
}

/// Give every server Guard fronts its own launch back.
pub(super) fn restore(ctx: &Ctx) -> Vec<String> {
    let mut notes = Vec::new();
    for (name, current) in servers(ctx) {
        if !is_relayed(&current) {
            continue;
        }
        let done = saved(ctx, &name)
            .map(|original| given_back(&current, &original))
            .or_else(|| unwrapped(&current))
            .ok_or_else(|| runtime("its original launch is unknown"))
            .and_then(|original| replace(ctx, &name, &current, &original));
        if let Err(failure) = done {
            notes.push(format!(
                "Guard could not take itself out of the browser server {name}: {}",
                reason(failure)
            ));
        }
    }
    notes
}

/// `manifest` with `notes` after its own.
pub(super) fn with_notes(manifest: String, notes: Vec<String>) -> Step<String> {
    if notes.is_empty() {
        return Ok(manifest);
    }
    let Ok(PyVal::Dict(mut entries)) = pyjson::parse(&manifest) else {
        return Err(Failure::Invalid);
    };
    let mut all = match entries.iter().find(|(key, _)| key == "notes") {
        Some((_, PyVal::List(own))) => own.clone(),
        _ => Vec::new(),
    };
    all.extend(notes.into_iter().map(PyVal::Str));
    set_member(&mut entries, "notes", PyVal::List(all));
    super::files::render(&PyVal::Dict(entries))
}

fn reason(failure: Failure) -> String {
    match failure {
        Failure::Runtime(text) | Failure::Refusal(text) | Failure::Os(text) => text,
        _ => "its launch could not be read".to_owned(),
    }
}

/// Whether the entry was changed.
fn connect(ctx: &Ctx, name: &str, current: &Entry) -> Step<bool> {
    let (original, refresh) = if is_relayed(current) {
        match saved(ctx, name) {
            Some(original) => (given_back(current, &original), true),
            None => return Ok(false),
        }
    } else if plain(current).is_some_and(|entry| direct::starts_browser(&entry)) {
        (current.clone(), false)
    } else {
        return Ok(false);
    };
    if !plain_name(name) {
        return Err(runtime(Stopped::Name.words()));
    }
    let launch = relay_entry(ctx, name, &original)?;
    let mut wanted = current.clone();
    for (key, value) in launch {
        let value = match (key.as_str(), member(current, "env"), value) {
            // What the person set on the connected entry since wins.
            ("env", Some(PyVal::Dict(own)), PyVal::Dict(mut env)) if refresh => {
                for (key, value) in own {
                    set_member(&mut env, key, value.clone());
                }
                PyVal::Dict(env)
            }
            (_, _, value) => value,
        };
        set_member(&mut wanted, &key, value);
    }
    if text(&wanted) == text(current) {
        return Ok(false);
    }
    if !refresh {
        let backup = json!({
            "name": name,
            "settings": path_text(&state_path(ctx)),
            "entry": text(&original),
        });
        write_file(
            &backup_path(ctx, name),
            backup.to_string().as_bytes(),
            0o600,
        )?;
    }
    replace(ctx, name, current, &wanted)?;
    Ok(true)
}

/// The relay launch for `original`. Only the native relay will do: without it the server keeps
/// its own launch.
fn relay_entry(ctx: &Ctx, name: &str, original: &Entry) -> Step<Entry> {
    let entry = plain(original).ok_or(Failure::Invalid)?;
    let env: Vec<Value> = entry
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| Some(json!([key, value.as_str()?])))
        .collect();
    let server = json!({
        "harness": "claude-code",
        "name": name,
        "source_scope": "global",
        "config_path": path_text(&state_path(ctx)),
        "command": entry.get("command"),
        "args": entry.get("args").cloned().unwrap_or_else(|| json!([])),
        "transport": "stdio",
        "env": env,
    });
    let server = server.as_object().ok_or(Failure::Invalid)?;
    let mut launch = proxy_launch::entry(ctx, PROXY, server)?;
    let native = plain(&launch).is_some_and(|entry| entry["args"][0] == json!("mcp-relay"));
    if !native {
        return Err(runtime(
            "this Guard has no native relay. Run `hol-guard update`, then `hol-guard install \
             claude-code`",
        ));
    }
    set_member(&mut launch, "type", PyVal::Str("stdio".into()));
    Ok(launch)
}

/// Swap one entry through Claude Code's own commands.
fn replace(ctx: &Ctx, name: &str, current: &Entry, wanted: &Entry) -> Step<()> {
    if !ctx.probes {
        return Err(runtime("Guard may not run Claude Code here"));
    }
    let variable = |key: &str| ctx.env(key).map(str::to_owned);
    let claude = commands::find(&ctx.user_home, variable)
        .ok_or_else(|| runtime("the `claude` command was not found"))?;
    let commands = Commands::new(claude, &ctx.home, state_path(ctx), variable);
    commands
        .replace(name, Some(current), wanted)
        .map_err(|stopped| {
            runtime(match stopped {
                Stopped::Gone => format!(
                    "{} Its original is kept in {}",
                    stopped.words(),
                    path_text(&backup_path(ctx, name))
                ),
                _ => stopped.words().to_owned(),
            })
        })
}

fn state_path(ctx: &Ctx) -> PathBuf {
    match ctx.env("CLAUDE_CONFIG_DIR").filter(|dir| !dir.is_empty()) {
        Some(dir) => ctx.absolute(&PathBuf::from(dir)).join(".claude.json"),
        None => ctx.home.join(".claude.json"),
    }
}

fn servers(ctx: &Ctx) -> Vec<(String, Entry)> {
    commands::servers(&state_path(ctx))
}

/// One file per server of one settings file: two setups of Claude Code may share a Guard folder
/// and name their servers alike.
fn backup_path(ctx: &Ctx, name: &str) -> PathBuf {
    let of = format!("{}\n{name}", path_text(&state_path(ctx)));
    let of = format!("{:x}", Sha256::digest(of.as_bytes()));
    let root = ctx.guard_home.join("managed").join("claude-code");
    root.join("mcp-backups")
        .join(format!("{name}-{}.json", &of[..16]))
}

/// The launch the person had before Guard's.
fn saved(ctx: &Ctx, name: &str) -> Option<Entry> {
    if !plain_name(name) {
        return None;
    }
    let backup: Value = serde_json::from_str(&state_text(&backup_path(ctx, name))?).ok()?;
    let settings = path_text(&state_path(ctx));
    if backup["name"] != json!(name) || backup["settings"] != json!(settings) {
        return None;
    }
    match pyjson::parse(backup.get("entry")?.as_str()?).ok()? {
        PyVal::Dict(entry) => Some(entry),
        _ => None,
    }
}

/// `original` with what the person changed on the connected entry since: Guard's own fields and
/// variables go, everything else is as it is now.
fn given_back(current: &Entry, original: &Entry) -> Entry {
    let env = |entry: &Entry| match member(entry, "env") {
        Some(PyVal::Dict(env)) => env.clone(),
        _ => Vec::new(),
    };
    let (now, before) = (env(current), env(original));
    let mut variables: Entry = before
        .iter()
        .filter_map(|(key, value)| {
            let value = if guards_variable(key) {
                value
            } else {
                member(&now, key)?
            };
            Some((key.clone(), value.clone()))
        })
        .collect();
    for (key, value) in now {
        if !guards_variable(&key) && member(&before, &key).is_none() {
            variables.push((key, value));
        }
    }
    let mut entry = Entry::new();
    for (key, value) in original {
        let value = match key.as_str() {
            "command" | "args" | "type" => value.clone(),
            "env" if matches!(value, PyVal::Dict(_)) => PyVal::Dict(std::mem::take(&mut variables)),
            _ => match member(current, key) {
                Some(value) => value.clone(),
                None => continue,
            },
        };
        entry.push((key.clone(), value));
    }
    for (key, value) in current {
        let guards = matches!(key.as_str(), "command" | "args" | "type" | "env");
        if !guards && member(original, key).is_none() {
            entry.push((key.clone(), value.clone()));
        }
    }
    if !variables.is_empty() {
        set_member(&mut entry, "env", PyVal::Dict(variables));
    }
    entry
}

/// The wrapped launch read out of the relay's own arguments.
fn unwrapped(current: &Entry) -> Option<Entry> {
    let args: Vec<String> = serde_json::from_value(plain(current)?.get("args")?.clone()).ok()?;
    let relay = crate::mcp_relay_args::parse(args.get(1..)?).ok()?;
    let mut entry = current.clone();
    set_member(&mut entry, "command", PyVal::Str(relay.command));
    let args = relay.args.into_iter().map(PyVal::Str).collect();
    set_member(&mut entry, "args", PyVal::List(args));
    if let Some((_, PyVal::Dict(env))) = entry.iter_mut().find(|(key, _)| key == "env") {
        env.retain(|(key, _)| relay.server_env_keys.contains(key) || !guards_variable(key));
    }
    Some(entry)
}

fn is_relayed(entry: &Entry) -> bool {
    plain(entry).is_some_and(|entry| direct::relayed(&entry))
}

fn member<'a>(entry: &'a Entry, key: &str) -> Option<&'a PyVal> {
    entry
        .iter()
        .find_map(|(name, value)| (name == key).then_some(value))
}

#[cfg(all(test, unix))]
#[path = "tests_claude_mcp.rs"]
mod tests;
