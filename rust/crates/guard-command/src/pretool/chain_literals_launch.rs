//! Whether a sandbox verdict for a projected command launches as judged:
//! the launcher re-derives the shape from the raw text, so a projection's
//! sandbox verdict holds only when that raw text runs the same shape.

use crate::native_command_controls::{explain_timed_out_review, strengthen};
use crate::pretool::workspace_contained::REASON;
use crate::pretool::PathContext;
use guard_contracts::PreToolResultV1;

pub(in crate::pretool) fn reviewed(mut projected: PreToolResultV1) -> PreToolResultV1 {
    projected.minimum_action = "review".into();
    projected.policy_action = "review".into();
    projected.decision = "deny".into();
    projected.explicitly_benign = false;
    projected.reason_code = "native_command_review_required".into();
    projected.reason = "HOL Guard requires review because protected execution cannot run this command as it was judged.".into();
    projected
}

/// A check that did not finish leaves a prompt, and the box is not one, so a
/// boxed answer goes back to its review. Any stronger answer stays.
///
/// One boxed answer stays: a late entry the sink launches only after a second
/// check finishes, readings included, and it was already late here.
pub(in crate::pretool) fn leave_a_review(judged: &mut PreToolResultV1, reason: &str) {
    let late = reason == "native_command_extension_evaluation_timed_out";
    let held = late && judged.reason == crate::contained_entry::UNFINISHED_ENTRY_REASON;
    if judged.minimum_action == "sandbox-required" && !held {
        *judged = reviewed(judged.clone());
        explain_timed_out_review(judged, late);
    }
    strengthen(judged, "review", reason);
}

/// `projected` for a command written out from a list whose settings were
/// dropped (`PY=python3; $PY -m pytest -q` is `python3 -m pytest -q`).
///
/// A read-only profile claims that program alone and starts it without a
/// shell, so it cannot start the list as sent. The workspace sandbox runs the
/// text as sent. `judge` therefore answers for the program as a later step of
/// a list, which it is, and only a workspace run replaces the profile's.
pub(in crate::pretool) fn as_a_list(
    projected: PreToolResultV1,
    written: &str,
    judge: impl FnOnce(&str) -> PreToolResultV1,
) -> PreToolResultV1 {
    let profile = projected.minimum_action == "sandbox-required"
        && projected.reason_code != REASON
        && !projected.action.sensitive_target;
    if !profile {
        return projected;
    }
    let listed = judge(&format!("true; {written}"));
    if listed.minimum_action == "sandbox-required" && listed.reason_code == REASON {
        listed
    } else {
        projected
    }
}

pub(in crate::pretool) fn launches_as_judged(
    projected: &PreToolResultV1,
    command: &str,
    context: PathContext<'_>,
) -> bool {
    let home = context.home_dir.map(std::path::Path::new);
    // The launcher reads the text under the session's home, which is where a
    // home tool script or `V=$HOME/app/.venv/bin/python` gets its shape.
    projected.reason_code == REASON
        && crate::pretool::workspace_session_home(home, || {
            crate::pretool::workspace_contained::admitted_workspace(context).is_some_and(
                |workspace| {
                    launcher_shape(command, &workspace)
                        || launches_where_it_enters(command, &workspace, context)
                },
            )
        })
}

/// Whether the launcher takes `command` in the project its first `cd` enters.
/// It starts the text there, where that `cd` moves nothing
/// (`cd ../app; T=make; $T check` runs `T=make; $T check`).
#[cfg(unix)]
fn launches_where_it_enters(
    command: &str,
    workspace: &std::path::Path,
    context: PathContext<'_>,
) -> bool {
    context
        .home_dir
        .and_then(|home| {
            let home = std::path::Path::new(home);
            crate::contained_box_fit::launch_root(command, workspace, home)
        })
        .filter(|root| root != workspace)
        .and_then(|root| {
            crate::pretool::workspace_contained::admitted_workspace(PathContext {
                cwd: root.to_str(),
                ..context
            })
        })
        .is_some_and(|root| launcher_shape(command, &root))
}

#[cfg(not(unix))]
fn launches_where_it_enters(
    _command: &str,
    _workspace: &std::path::Path,
    _context: PathContext<'_>,
) -> bool {
    false
}

#[cfg(unix)]
fn launcher_shape(command: &str, workspace: &std::path::Path) -> bool {
    crate::pretool::workspace_exact_shape(command, workspace).is_some()
}

#[cfg(not(unix))]
fn launcher_shape(_command: &str, _workspace: &std::path::Path) -> bool {
    false
}

#[cfg(test)]
#[path = "chain_literals_launch_tests.rs"]
mod tests;
