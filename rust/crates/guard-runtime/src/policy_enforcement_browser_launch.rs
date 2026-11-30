//! BP-T163: how a browser MCP server that reaches the hook was launched.
//!
//! The relay decides a browser call with the server's launch in hand, so a shared-profile or
//! remote-debugging launch keeps its review there. A hook payload names only the server, so the
//! hook reads the launch from the harness's own MCP configuration: Claude Code's project
//! `.mcp.json`, its user state file (user and local scope) and Codex's `config.toml`. The
//! routine lift needs every entry that declares the server to be a local command launch of a
//! named package whose arguments and environment the hook can read; the hook adapter then
//! requires that package to be one the matched driver profile names. A server the hook finds nowhere, a remote server,
//! an entry it cannot read and a harness whose configuration it does not read all keep the review.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use guard_command::hook_adapter_browser::{server_launch, ServerLaunch};
use serde_json::{Map, Value};

/// The largest configuration file the hook reads. A bigger one keeps the review.
const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;

/// Environment names that point a browser server at an existing browser or profile.
const ATTACH_ENV_PARTS: [&str; 6] = [
    "CDP",
    "ENDPOINT",
    "DEBUGGING",
    "USER_DATA",
    "PROFILE",
    "EXTENSION",
];

#[cfg(test)]
thread_local! {
    static TEST_HOME: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Point the launch lookup at `home` for this test thread.
#[cfg(test)]
pub(crate) fn set_test_home(home: Option<PathBuf>) {
    TEST_HOME.with(|slot| *slot.borrow_mut() = home);
}

fn home() -> Option<PathBuf> {
    #[cfg(test)]
    {
        TEST_HOME.with(|slot| slot.borrow().clone())
    }
    #[cfg(not(test))]
    {
        std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
    }
}

/// Every launch `harness`'s configuration declares for `server`, as seen from a session in `cwd`.
/// `None` when any declaring entry is not a readable local launch of a named package, when an
/// entry's environment points the browser at an existing one, or when no entry declares the
/// server.
pub(super) fn server_launches(
    harness: &str,
    server: &str,
    cwd: Option<&str>,
) -> Option<Vec<ServerLaunch>> {
    let home = home()?;
    let entries = match harness {
        "claude-code" => claude_code_entries(&home, cwd, server)?,
        "codex" => codex_entries(&home, server)?,
        _ => return None,
    };
    if entries.is_empty() {
        return None;
    }
    entries.iter().map(local_launch).collect()
}

/// A local command launch, or `None` for a remote server, an unreadable entry, a command that
/// names no package (`server_launch`) or an environment that attaches the browser to an
/// existing one.
fn local_launch(entry: &Map<String, Value>) -> Option<ServerLaunch> {
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .filter(|command| !command.trim().is_empty())?;
    if entry.contains_key("url") || entry.contains_key("serverUrl") {
        return None;
    }
    let args = match entry.get("args") {
        None => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()?,
        Some(_) => return None,
    };
    match entry.get("env") {
        None => {}
        Some(Value::Object(env)) => {
            if env.keys().any(|name| attach_env(name)) {
                return None;
            }
        }
        Some(_) => return None,
    }
    server_launch(command, &args)
}

fn attach_env(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ATTACH_ENV_PARTS.iter().any(|part| upper.contains(part))
}

/// Every Claude Code entry that declares `server`: each `.mcp.json` from the session directory
/// up to the filesystem root, then the user state file's user scope and the local scope of each
/// of those directories. Claude Code keys both by the project root, and the session directory can
/// be any folder below it after a `cd`, so every ancestor is read: an override in any of them is
/// part of the union, and every entry must pass. `None` when a file that exists cannot be read as
/// a JSON object.
fn claude_code_entries(
    home: &Path,
    cwd: Option<&str>,
    server: &str,
) -> Option<Vec<Map<String, Value>>> {
    let ancestors: Vec<&Path> = cwd
        .map(|cwd| Path::new(cwd).ancestors().collect())
        .unwrap_or_default();
    let mut entries = Vec::new();
    for dir in &ancestors {
        if let Some(project) = json_object(&dir.join(".mcp.json"))? {
            push_entry(&mut entries, project.get("mcpServers"), server)?;
        }
    }
    if let Some(state) = json_object(&home.join(".claude.json"))? {
        push_entry(&mut entries, state.get("mcpServers"), server)?;
        let projects = state.get("projects").and_then(Value::as_object);
        for dir in &ancestors {
            let Some(key) = dir.to_str() else {
                return None;
            };
            let local = projects
                .and_then(|projects| projects.get(key))
                .and_then(Value::as_object)
                .and_then(|project| project.get("mcpServers"));
            push_entry(&mut entries, local, server)?;
        }
    }
    Some(entries)
}

/// Codex's `mcp_servers.<server>` table, from `$CODEX_HOME/config.toml` or `~/.codex`.
fn codex_entries(home: &Path, server: &str) -> Option<Vec<Map<String, Value>>> {
    let codex_home = std::env::var_os("CODEX_HOME")
        .filter(|path| !path.is_empty() && cfg!(not(test)))
        .map_or_else(|| home.join(".codex"), PathBuf::from);
    let Some(text) = bounded_text(&codex_home.join("config.toml"))? else {
        return Some(Vec::new());
    };
    let table: toml::Table = text.parse().ok()?;
    let config = serde_json::to_value(table).ok()?;
    let mut entries = Vec::new();
    push_entry(&mut entries, config.get("mcp_servers"), server)?;
    Some(entries)
}

/// Add the entry `servers` holds for `server`. `None` when the entry is not an object.
fn push_entry(
    entries: &mut Vec<Map<String, Value>>,
    servers: Option<&Value>,
    server: &str,
) -> Option<()> {
    match servers
        .and_then(Value::as_object)
        .and_then(|map| map.get(server))
    {
        None => Some(()),
        Some(Value::Object(entry)) => {
            entries.push(entry.clone());
            Some(())
        }
        Some(_) => None,
    }
}

/// The JSON object a configuration file holds: `Some(None)` when the file does not exist, `None`
/// when it exists but cannot be read as a JSON object within the size bound.
fn json_object(path: &Path) -> Option<Option<Map<String, Value>>> {
    let Some(text) = bounded_text(path)? else {
        return Some(None);
    };
    match serde_json::from_str(&text).ok()? {
        Value::Object(map) => Some(Some(map)),
        _ => None,
    }
}

fn bounded_text(path: &Path) -> Option<Option<String>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(None),
        Err(_) => return None,
    };
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return None;
    }
    Some(Some(text))
}
