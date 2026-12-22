//! The two rules that let the sink find every process a run's box holds
//! (GSB-T051).
//!
//! A process that leaves the run's process group with `setsid` would outlive
//! the run, still able to write to the workspace. The profile allows reading
//! the run's marker file and denies reading its sentinel, and the sink asks
//! each of the user's processes for both after the run: only a process that
//! carries this profile answers allow and deny. Both files sit side by side
//! in the Guard home, which the box can neither read past these rules nor
//! write, so nothing in the box can move or remove them. The rules come last,
//! after the Guard home's own denial, so no other rule decides these paths.

use super::super::credentials::seatbelt_string;
use super::Input;
use crate::restricted_pytest::RestrictedPytestError;
use std::path::{Component, Path};

/// The marker and sentinel rules for `input`, or none when the run names
/// neither. A run that names one alone, or names paths that are not two
/// distinct plain files in one directory of the Guard home, is refused.
pub(super) fn rules(input: &Input) -> Result<Vec<String>, RestrictedPytestError> {
    let (marker, sentinel) = match (input.box_marker.as_deref(), input.box_sentinel.as_deref()) {
        (None, None) => return Ok(Vec::new()),
        (Some(marker), Some(sentinel)) => (marker, sentinel),
        _ => return Err(super::workspace_profile::invalid()),
    };
    let guard_home = input
        .guard_home
        .as_deref()
        .ok_or_else(super::workspace_profile::invalid)?;
    // The sink names the marks by their canonical paths; the Guard home may
    // be named through a link, such as `/tmp` for `/private/tmp`.
    let canonical = std::fs::canonicalize(guard_home).ok();
    let within = |path: &Path| {
        inside(path, guard_home) || canonical.as_deref().is_some_and(|home| inside(path, home))
    };
    if marker == sentinel
        || marker.parent() != sentinel.parent()
        || !within(marker)
        || !within(sentinel)
    {
        return Err(super::workspace_profile::invalid());
    }
    let (Some(marker), Some(sentinel)) = (marker.to_str(), sentinel.to_str()) else {
        return Err(super::workspace_profile::invalid());
    };
    Ok(vec![
        format!(
            "(allow file-read-data (literal {}))",
            seatbelt_string(marker)
        ),
        format!(
            "(deny file-read-data (literal {}))",
            seatbelt_string(sentinel)
        ),
    ])
}

/// Whether `path` is an absolute, plain path strictly below `root`.
fn inside(path: &Path, root: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::RootDir | Component::Normal(_)))
        && path != root
        && path.starts_with(root)
}

#[cfg(test)]
#[path = "workspace_box_marks_tests.rs"]
mod tests;
