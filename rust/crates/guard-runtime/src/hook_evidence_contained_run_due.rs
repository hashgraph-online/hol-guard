//! Whether a saved contained run is ready, read without the writer slot.

use std::path::Path;

use super::{checked_directory, spooled_names, Spooled, MAX_SPOOLED};

/// Whether a contained run saved for `guard_home` is ready to be recorded.
/// Reads the saved files only and takes no writer slot, so a watcher can ask
/// often without holding up the writer's other callers.
pub(crate) fn runs_due(guard_home: &Path) -> bool {
    let Some(directory) = checked_directory::<super::super::run::ContainedRun>(guard_home) else {
        return false;
    };
    spooled_names(&directory)
        .into_iter()
        .take(MAX_SPOOLED)
        .any(|name| {
            let Ok(Some(bytes)) = crate::managed_resident::private_file::read_private_bytes(
                &directory.join(&name),
                guard_home,
                "contained_failure_spool",
            ) else {
                return false;
            };
            serde_json::from_slice::<super::super::run::ContainedRun>(&bytes)
                .ok()
                .filter(Spooled::is_valid)
                .is_some_and(|run| run.due_now())
        })
}
