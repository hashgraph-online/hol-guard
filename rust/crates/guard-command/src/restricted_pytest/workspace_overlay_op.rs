//! The native operations over a Linux run's overlay: `apply_workspace_overlay`
//! checks and applies it, and `check_workspace_overlay` runs the same checks
//! and changes nothing, so a caller can keep its undo record in between.

use super::workspace_linked::LinkedGit;
use super::workspace_overlay::{check_linked, invalid};
use super::*;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    workspace: PathBuf,
    upper: PathBuf,
    write_denials: Vec<PathBuf>,
    /// A linked worktree's shared Git directory and its overlay upper layer.
    #[serde(default)]
    linked_git: Option<LinkedGit>,
    #[serde(default)]
    shared_upper: Option<PathBuf>,
    /// Added to every request by the Python bridge; unused here.
    #[serde(default, rename = "search_path")]
    _search_path: String,
}

pub(super) fn evaluate(operation: &str, input: &Value) -> Option<Value> {
    let write = match operation {
        "apply_workspace_overlay" => true,
        "check_workspace_overlay" => false,
        _ => return None,
    };
    let result = serde_json::from_value::<Input>(input.clone())
        .map_err(|_| invalid())
        .and_then(|input| {
            if !input.workspace.is_absolute()
                || !input.upper.is_absolute()
                || input.upper.starts_with(&input.workspace)
                || input.workspace.starts_with(&input.upper)
            {
                return Err(invalid());
            }
            let shared = match (&input.linked_git, &input.shared_upper) {
                (None, None) => None,
                (Some(linked), Some(upper)) => Some((
                    linked.with_layers(&input.workspace, &[upper], &[&input.upper])?,
                    upper.as_path(),
                )),
                _ => return Err(invalid()),
            };
            check_linked(
                &input.upper,
                &input.workspace,
                &input.write_denials,
                shared,
                write,
            )
        });
    Some(match result {
        Ok(count) if write => json!({"value": {"applied": count}}),
        Ok(count) => json!({"value": {"checked": count}}),
        Err(error) => crate::restricted_command::error_reply(error),
    })
}
