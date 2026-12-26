//! Where an AI tool keeps its settings, for `browser_driver_connect`.

use std::collections::HashMap;
use std::path::PathBuf;

/// The variables that move an AI tool's settings file.
pub(crate) const SETTINGS_VARIABLES: [&str; 2] = ["CLAUDE_CONFIG_DIR", "CODEX_HOME"];

/// Where the AI tool keeps its settings, and what it reads them from.
#[derive(Debug, Clone)]
pub(crate) struct Environment {
    pub(crate) home: PathBuf,
    pub(crate) variables: HashMap<String, String>,
    /// Change Claude Code's servers through its own commands. Claude Code rewrites that file while
    /// it works, so only a test home without Claude Code writes it directly.
    pub(crate) claude_commands: bool,
}

impl Environment {
    /// This process's home folder and the AI tools' settings variables.
    pub(crate) fn current() -> Option<Self> {
        let home = crate::claude_hook_bridge::home_directory()?;
        let variables = SETTINGS_VARIABLES
            .iter()
            .filter_map(|name| Some(((*name).to_owned(), std::env::var(name).ok()?)))
            .collect();
        Some(Self {
            home,
            variables,
            claude_commands: true,
        })
    }

    /// [`Self::current`] for a command the person runs in a project folder, whose own servers
    /// count too. The daemon runs in no project.
    pub(crate) fn here() -> Option<Self> {
        let mut environment = Self::current()?;
        if let Ok(folder) = std::env::current_dir() {
            let folder = folder.to_string_lossy().into_owned();
            environment.variables.insert("PWD".to_owned(), folder);
        }
        Some(environment)
    }
}
