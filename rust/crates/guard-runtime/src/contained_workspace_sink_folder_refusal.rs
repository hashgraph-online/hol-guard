//! A launch that could not search its folder is noted, so the same command is
//! reviewed next time instead of being refused again.

use serde_json::Value;
use std::path::Path;

use super::{Failure, SANDBOX_UNAVAILABLE};

/// The refusals the folder itself causes. The same folder raises them again.
const FOLDER_REASONS: &[&str] = &[
    "workspace_contained_protected_file_linked",
    "workspace_contained_link_check_budget",
    "workspace_contained_multi_link_budget",
    "workspace_contained_credential_names_budget",
];
/// The Linux backend's words for a credential walk that could not finish.
const UNINSPECTED: &str = "could not inspect all of the workspace";
const MESSAGE: &str = "HOL Guard could not check this folder for its workspace sandbox, so nothing ran. Run the same command again and HOL Guard will ask you about it.";

/// `failure`, noted and reworded when the folder in `input` caused it. A note
/// that cannot be written leaves the message as it was.
pub(super) fn remember(mut failure: Failure, input: &Value) -> Failure {
    let caused_by_folder = FOLDER_REASONS.contains(&failure.reason.as_str())
        || (failure.reason == SANDBOX_UNAVAILABLE && failure.message.contains(UNINSPECTED));
    let text = |key: &str| input.get(key).and_then(Value::as_str).map(Path::new);
    if let (true, Some(guard_home), Some(workspace)) =
        (caused_by_folder, text("guard_home"), text("workspace"))
    {
        if guard_command::contained_box_fit::record_refusal(guard_home, workspace) {
            MESSAGE.clone_into(&mut failure.message);
        }
    }
    failure
}

#[cfg(test)]
#[path = "contained_workspace_sink_folder_refusal_tests.rs"]
mod tests;
