//! Whether the contained sink can plan a run in the directory it was asked
//! from.
//!
//! The evaluation and pytest profiles run with the session directory as the
//! sandbox's workspace, and their planner refuses one that is not a project
//! root: a broad or sensitive root, or a folder with no project marker and no
//! root test module, such as a folder that only holds several checkouts.
//! Handing such a call to that planner ends in a refusal the user cannot
//! approve, so the call keeps the review it had, which the general workspace
//! sandbox then takes where it admits the directory.
use std::path::Path;

/// Profiles the sink plans against the session directory itself.
const SESSION_ROOTED: [&str; 4] = [
    "native_python_eval_readonly_containment_required",
    "native_node_eval_readonly_containment_required",
    "native_bun_eval_readonly_containment_required",
    "native_pytest_readonly_containment_required",
];

/// `false` only when the sink would refuse the directory: an existing one
/// its planner does not take as a project root. A leading directory change
/// is the sink's own to re-anchor, and a directory that does not exist here
/// is not this check's to judge.
pub(super) fn sink_plans_from(
    reason: Option<&str>,
    command: Option<&str>,
    cwd: Option<&str>,
    home_dir: Option<&str>,
) -> bool {
    if !reason.is_some_and(|reason| SESSION_ROOTED.contains(&reason)) {
        return true;
    }
    if command.is_some_and(|command| {
        let command = command.trim_start();
        command.starts_with("cd ") || command.starts_with("cd\t") || command.starts_with("pushd ")
    }) {
        return true;
    }
    let Some(cwd) = cwd.map(Path::new).filter(|cwd| cwd.is_dir()) else {
        return true;
    };
    planner_accepts(cwd, home_dir.map(Path::new))
}

#[cfg(unix)]
fn planner_accepts(cwd: &Path, home: Option<&Path>) -> bool {
    crate::restricted_pytest::contained_workspace_accepted(cwd, home)
}

/// The read-only planner exists only on Unix hosts; elsewhere the route is
/// left exactly as it was.
#[cfg(not(unix))]
fn planner_accepts(_cwd: &Path, _home: Option<&Path>) -> bool {
    true
}
