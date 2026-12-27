//! The list the workspace sandbox runs for a command the hook admitted.
use super::{split_boxed, split_with_hosts, Chain};
use crate::pretool::{generic, PathContext};
use std::path::Path;

/// A list the sink steps, and the text the hook judged for it.
#[derive(Debug, Clone, PartialEq)]
pub struct Admitted {
    pub text: String,
    pub chain: Chain,
}

/// `command` as the list the sink steps, or `None` when there is none.
///
/// The hook judges `source .venv/bin/activate && pytest` as the `pytest` of
/// that environment, so a list that does not read as written is read again as
/// the command the hook judged. The receipt still binds the original text.
/// `boxed` is set only for a list the hook let into the workspace box.
pub fn admitted(
    command: &str,
    workspace: &Path,
    home: Option<&str>,
    boxed: bool,
) -> Option<Admitted> {
    let read = if boxed { split_boxed } else { split_with_hosts };
    let list = |text: String| {
        let chain = read(&text, workspace, home)?;
        Some(Admitted { text, chain })
    };
    list(command.to_owned()).or_else(|| {
        let context = PathContext {
            home_dir: home,
            cwd: workspace.to_str(),
            ..PathContext::default()
        };
        list(generic::contained_target(command, context)?)
    })
}

#[cfg(test)]
#[path = "windows_workspace_admitted_tests.rs"]
mod tests;
