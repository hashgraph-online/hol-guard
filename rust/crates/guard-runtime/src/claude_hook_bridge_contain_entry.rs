//! Contained entry for Claude Code: a session that runs its shell commands in
//! Claude Code's own sandbox keeps the ordinary review.
//!
//! Guard's box cannot start inside that sandbox, so a command sent to it
//! would end as a tool error where a review can still be answered. The hook
//! runs outside the sandbox and is told nothing about it, so this reads the
//! settings files that turn it on. A setting passed only on Claude Code's
//! command line is not visible here.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde_json::Value;

const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
const MANAGED_SETTINGS: [&str; 2] = [
    "/Library/Application Support/ClaudeCode/managed-settings.json",
    "/etc/claude-code/managed-settings.json",
];

/// Mark `data` when contained entry is on for Claude Code and its own sandbox
/// is turned on for this session.
pub(super) fn mark_sandboxed(data: &mut String, guard_home: Option<&Path>, harness: &str) {
    if harness != "claude-code" || !guard_command::contained_entry::enabled(guard_home, harness) {
        return;
    }
    let Ok(payload) = serde_json::from_str::<Value>(data) else {
        // An unreadable payload names no command to admit.
        return;
    };
    let user = std::env::var_os("CLAUDE_CONFIG_DIR")
        .map(PathBuf::from)
        .or_else(|| super::home_directory().map(|home| home.join(".claude")));
    let projects = [
        std::env::var_os("CLAUDE_PROJECT_DIR").map(PathBuf::from),
        payload
            .get("cwd")
            .and_then(Value::as_str)
            .map(PathBuf::from),
    ];
    let files = user
        .map(|folder| folder.join("settings.json"))
        .into_iter()
        .chain(projects.into_iter().flatten().flat_map(|project| {
            ["settings.json", "settings.local.json"].map(|name| project.join(".claude").join(name))
        }))
        .chain(MANAGED_SETTINGS.map(PathBuf::from));
    if sandbox_on(files) {
        guard_command::contained_entry::mark_unreachable(data);
    }
}

/// Whether any of `files` turns the sandbox on. A file that is there and
/// cannot be read as settings counts as on, which only keeps a review.
fn sandbox_on(files: impl Iterator<Item = PathBuf>) -> bool {
    files.into_iter().any(|file| {
        let metadata = match std::fs::metadata(&file) {
            Ok(metadata) => metadata,
            // Only a file that is not there says nothing about the sandbox.
            Err(error) => {
                return !matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory);
            }
        };
        if !metadata.is_file() || metadata.len() > MAX_SETTINGS_BYTES {
            return true;
        }
        let Ok(text) = std::fs::read_to_string(&file) else {
            return true;
        };
        if text.trim().is_empty() {
            return false;
        }
        serde_json::from_str::<Value>(&text).map_or(true, |settings| {
            settings.pointer("/sandbox/enabled") == Some(&Value::Bool(true))
        })
    })
}

#[cfg(test)]
#[path = "claude_hook_bridge_contain_entry_tests.rs"]
mod tests;
