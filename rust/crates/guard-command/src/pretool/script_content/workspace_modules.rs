//! Workspace modules a program fed on standard input imports.
//!
//! A Python program fed on standard input is screened for reaching past the
//! workspace (`host_reach`): signalling processes, code built at run time,
//! strings that name paths outside the checkout. That bar is for the text the
//! agent sends. The project's own modules it imports run unscreened when
//! `python3 -c 'import pkg'`, a script in the workspace or a test run loads
//! them in the same sandbox, so holding them to it only sent ordinary checks
//! (`import more_itertools`, `from toolz import compose`) to review while the
//! `-c` spelling ran. Their network use, credential stores and system files
//! are still read, as they are on every route.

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
