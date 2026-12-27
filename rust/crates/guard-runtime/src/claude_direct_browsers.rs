//! The browser drivers Claude Code starts without Guard's relay in front.
//!
//! Guard's setup connects only the servers of the person's own user scope. A server from a
//! project, from one folder's private settings or from a plugin keeps its own launch, so setup
//! and status name it instead of calling the browser protected.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::browser_driver_connect::DRIVERS;

/// A settings file larger than this is not read.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// In how many of Claude Code's known projects the project's own file is looked for.
const MAX_PROJECTS: usize = 500;
/// The proxy word every launch through the relay carries.
pub(crate) const PROXY: &str = "claude-code-mcp-proxy";

/// Where a server that stays outside the relay is declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Place {
    Folder,
    Project,
    Plugin,
}

impl Place {
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::Folder => "one folder's private settings",
            Self::Project => "a project's .mcp.json",
            Self::Plugin => "a plugin",
        }
    }
}

/// One browser driver that Claude Code starts directly.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Direct {
    pub(crate) name: String,
    pub(crate) place: Place,
}

/// A bounded JSON object, or `None` for a file that is absent, too large or not one.
pub(crate) fn object(path: &Path) -> Option<Map<String, Value>> {
    let facts = std::fs::metadata(path).ok()?;
    if !facts.is_file() || facts.len() > MAX_FILE_BYTES {
        return None;
    }
    match serde_json::from_slice(&std::fs::read(path).ok()?).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}

/// Whether an entry's launch goes through Guard's relay for Claude Code.
pub(crate) fn relayed(entry: &Map<String, Value>) -> bool {
    entry
        .get("args")
        .and_then(Value::as_array)
        .is_some_and(|args| {
            args.windows(2)
                .any(|pair| pair[0].as_str() == Some("guard") && pair[1].as_str() == Some(PROXY))
        })
}

/// Whether an entry starts a browser driver Guard knows, with nothing in front.
pub(crate) fn starts_browser(entry: &Map<String, Value>) -> bool {
    !relayed(entry) && DRIVERS.iter().any(|driver| driver.launches(entry))
}

fn collect(found: &mut BTreeSet<Direct>, servers: Option<&Value>, place: Place) {
    let Some(servers) = servers.and_then(Value::as_object) else {
        return;
    };
    for (name, entry) in servers {
        if entry.as_object().is_some_and(starts_browser) {
            found.insert(Direct {
                name: name.clone(),
                place,
            });
        }
    }
}

/// Every browser driver Claude Code starts directly from outside the user scope, for `home` and
/// a session in `cwd`. `config` is the person's own Claude Code settings folder, when set.
pub(crate) fn outside(home: &Path, config: Option<&Path>, cwd: Option<&Path>) -> Vec<Direct> {
    let config = config.filter(|folder| !folder.as_os_str().is_empty());
    let mut found = BTreeSet::new();
    let mut projects: BTreeSet<PathBuf> = cwd
        .into_iter()
        .flat_map(Path::ancestors)
        .map(Path::to_path_buf)
        .collect();
    if let Some(state) = object(&config.unwrap_or(home).join(".claude.json")) {
        let folders = state.get("projects").and_then(Value::as_object);
        for (at, (path, folder)) in folders.into_iter().flatten().enumerate() {
            collect(&mut found, folder.get("mcpServers"), Place::Folder);
            // Guard's background service has no folder of its own. Claude Code keeps a list of
            // the projects it was used in, and each of them may start a browser.
            if at < MAX_PROJECTS {
                projects.insert(PathBuf::from(path));
            }
        }
    }
    for dir in projects.iter().filter(|dir| dir.is_absolute()) {
        if let Some(project) = object(&dir.join(".mcp.json")) {
            collect(&mut found, project.get("mcpServers"), Place::Project);
        }
    }
    let settings = config.map_or_else(|| home.join(".claude"), Path::to_path_buf);
    for root in plugin_folders(&settings) {
        let root = Path::new(&root);
        if let Some(servers) = object(&root.join(".mcp.json")) {
            // A plugin's file may hold the servers with or without the outer key.
            let servers = servers
                .get("mcpServers")
                .cloned()
                .unwrap_or(Value::Object(servers));
            collect(&mut found, Some(&servers), Place::Plugin);
        }
        if let Some(plugin) = object(&root.join(".claude-plugin/plugin.json")) {
            collect(&mut found, plugin.get("mcpServers"), Place::Plugin);
        }
    }
    found.into_iter().collect()
}

fn plugin_folders(settings: &Path) -> Vec<String> {
    let Some(list) = object(&settings.join("plugins/installed_plugins.json")) else {
        return Vec::new();
    };
    list.get("plugins")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(Map::values)
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|row| row.get("installPath")?.as_str().map(str::to_owned))
        .collect()
}

/// `name (a plugin), other (a project's .mcp.json)`.
pub(crate) fn named(direct: &[Direct]) -> String {
    let words = |one: &Direct| format!("{} ({})", one.name, one.place.words());
    direct.iter().map(words).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
#[path = "claude_direct_browsers_tests.rs"]
mod tests;
