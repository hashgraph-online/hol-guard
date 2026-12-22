//! A launch that could not search its folder or set up its path check is noted,
//! so the same command is reviewed next time instead of being refused again.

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
/// A repository in the folder has gating hooks the box cannot keep.
const UNSERVED: &str = "cannot keep this repository's gating Git hooks";
/// The box's path check could not be set up, so nothing was started.
const UNCHECKED: &str = "(pin_check)";
const MESSAGE: &str = "HOL Guard could not check this folder for its workspace sandbox, so nothing ran. Run the same command again and HOL Guard will ask you about it.";

/// `failure`, noted and reworded when the folder `root`, where the box was
/// rooted, caused it. A note that cannot be written leaves the message as it
/// was.
pub(super) fn remember(mut failure: Failure, guard_home: &Path, root: &Path) -> Failure {
    let caused_by_folder = FOLDER_REASONS.contains(&failure.reason.as_str())
        || (failure.reason == SANDBOX_UNAVAILABLE
            && [UNINSPECTED, UNCHECKED, UNSERVED]
                .iter()
                .any(|words| failure.message.contains(words)));
    if caused_by_folder && guard_command::contained_box_fit::record_refusal(guard_home, root) {
        MESSAGE.clone_into(&mut failure.message);
    }
    failure
}

#[cfg(test)]
#[path = "contained_workspace_sink_folder_refusal_tests.rs"]
mod tests;
