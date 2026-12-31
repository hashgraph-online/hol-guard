//! A launch that could not search its folder or set up its path check is noted,
//! so the same command is reviewed next time instead of being refused again. The
//! same goes for a folder whose undo copy could not be kept.

use std::path::Path;

use super::journal::{NOT_RUN, UNDO_JOURNAL_HELD};
use super::{Failure, SANDBOX_UNAVAILABLE};

/// The folder is too large to search, or its Git data took too long to check.
const TOO_LARGE: &str = "workspace_contained_link_check_budget";
/// The search ran out of time. The folder is looked at again within minutes.
const SLOW: &str = "workspace_contained_link_check_slow";
/// The refusals the folder itself causes. The same folder raises them again.
const FOLDER_REASONS: &[&str] = &[
    "workspace_contained_protected_file_linked",
    TOO_LARGE,
    SLOW,
    "workspace_contained_multi_link_budget",
    "workspace_contained_credential_names_budget",
];
/// The Linux backend's words for a credential walk that could not finish.
const UNINSPECTED: &str = "could not inspect all of the workspace";
/// A repository in the folder has gating hooks the box cannot keep.
const UNSERVED: &str = "cannot keep this repository's gating Git hooks";
/// The box's path check could not be set up, so nothing was started.
const UNCHECKED: &str = "(pin_check)";
const TOO_LARGE_MESSAGE: &str = "This folder holds more than HOL Guard can check within its limits on size and time, so nothing ran in its workspace sandbox. Run the same command again and HOL Guard will ask you about it.";
const SLOW_MESSAGE: &str = "HOL Guard ran out of time checking this folder for its workspace sandbox, so nothing ran. Run the same command again and HOL Guard will ask you about it.";
const MESSAGE: &str = "HOL Guard could not check this folder for its workspace sandbox, so nothing ran. Run the same command again and HOL Guard will ask you about it.";

/// Follows the limit the undo copy reached, which the message already names.
const UNDO_NEXT: &str = "Or run the same command again, and HOL Guard will ask you about it.";

/// Whether the undo copy stopped the run before it began. One that failed
/// later is not a run to repeat, or depends on what that command changed.
fn undo_copy_not_kept(failure: &Failure) -> bool {
    failure.reason == UNDO_JOURNAL_HELD && failure.message.starts_with(NOT_RUN)
}

/// `failure`, noted and reworded when the folder `root`, where the box was
/// rooted, caused it. A note that cannot be written leaves the message as it
/// was.
pub(super) fn remember(mut failure: Failure, guard_home: &Path, root: &Path) -> Failure {
    if undo_copy_not_kept(&failure) {
        if guard_command::contained_box_fit::record_refusal(guard_home, root) {
            failure.message = format!("{} {UNDO_NEXT}", failure.message);
        }
        return failure;
    }
    let caused_by_folder = FOLDER_REASONS.contains(&failure.reason.as_str())
        || (failure.reason == SANDBOX_UNAVAILABLE
            && [UNINSPECTED, UNCHECKED, UNSERVED]
                .iter()
                .any(|words| failure.message.contains(words)));
    let (note, message): (fn(&Path, &Path) -> bool, _) = match failure.reason.as_str() {
        TOO_LARGE => (
            guard_command::contained_box_fit::record_too_large,
            TOO_LARGE_MESSAGE,
        ),
        SLOW => (guard_command::contained_box_fit::record_slow, SLOW_MESSAGE),
        _ => (guard_command::contained_box_fit::record_refusal, MESSAGE),
    };
    if caused_by_folder && note(guard_home, root) {
        message.clone_into(&mut failure.message);
    }
    failure
}

#[cfg(test)]
#[path = "contained_workspace_sink_folder_refusal_tests.rs"]
mod tests;
