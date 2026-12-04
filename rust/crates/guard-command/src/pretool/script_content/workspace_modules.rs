//! Workspace modules a program fed on standard input imports.
//!
//! A Python program fed on standard input is screened for reaching past the
//! workspace (`host_reach`): signalling processes, code built at run time,
//! strings that name paths outside the checkout. Ordinary library code trips
//! the computed-code part of that screen (`more_itertools` calls
//! `__import__`, `toolz` loads modules with `import_module(name)`), while the
//! same modules run in the same sandbox when `python3 -c 'import pkg'` loads
//! them. A module inside the workspace therefore skips only that check; its
//! signals, host modules and outside paths still keep the program's review.

use std::path::{Component, Path, PathBuf};

/// The admitted workspace, resolved once for the modules of one program.
pub(super) struct Project(Option<PathBuf>);

impl Project {
    pub(super) fn of(workspace: Option<&Path>) -> Self {
        Self(workspace.and_then(|workspace| std::fs::canonicalize(workspace).ok()))
    }

    /// Whether `module` is a file inside the workspace and outside any
    /// `.git` directory, as resolved now.
    pub(super) fn holds(&self, module: &Path) -> bool {
        let Some(root) = self.0.as_deref() else {
            return false;
        };
        let Ok(module) = std::fs::canonicalize(module) else {
            return false;
        };
        module.strip_prefix(root).is_ok_and(|inside| {
            inside.components().next().is_some()
                && inside
                    .components()
                    .all(|part| matches!(part, Component::Normal(name) if name != ".git"))
        })
    }
}

#[cfg(test)]
#[path = "workspace_modules_tests.rs"]
mod tests;
