//! Claude Code's part of `browser_driver_connect`: the confirmed entry goes in through
//! `claude mcp add-json`, never by writing the settings file.

use std::path::Path;

use super::write::{changed, read_settings, save_backup, Write};
use super::{Environment, Failure};
use crate::claude_mcp_commands::{find, servers_in, Commands, Entry};

/// Put the entry `name` of the previewed settings in place, if the file is still the one the
/// preview read.
pub(super) fn write(
    change: &Write<'_>,
    name: &str,
    environment: &Environment,
) -> Result<(), Failure> {
    let wanted = entry(Some(change.after), name).ok_or_else(|| {
        Failure::new(
            "settings_unwritable",
            "Guard cannot read the entry it was about to add.",
        )
    })?;
    let variable = |key: &str| match environment.variables.get(key) {
        Some(value) => Some(value.clone()),
        None => std::env::var(key).ok(),
    };
    let claude = find(&environment.home, variable).ok_or_else(|| {
        Failure::new(
            "claude_command_missing",
            "Guard adds servers to Claude Code with its own `claude` command, and that command \
             was not found. Install the Claude Code command line, then try again.",
        )
    })?;
    if read_settings(change.path)?.as_deref() != change.before {
        return Err(changed(change.path));
    }
    save_backup(change)?;
    let current = entry(change.before, name);
    let home: &Path = &environment.home;
    Commands::new(claude, home, change.path.to_path_buf(), variable)
        .replace(name, current.as_ref(), &wanted)
        .map_err(|stopped| Failure::new("write_failed", stopped.words()))
}

fn entry(settings: Option<&[u8]>, name: &str) -> Option<Entry> {
    servers_in(std::str::from_utf8(settings?).ok()?)
        .into_iter()
        .find_map(|(found, entry)| (found == name).then_some(entry))
}

#[cfg(all(test, unix))]
#[path = "browser_driver_connect_claude_tests.rs"]
mod tests;
