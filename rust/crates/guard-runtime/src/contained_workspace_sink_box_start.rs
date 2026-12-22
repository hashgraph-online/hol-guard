//! Whether the sandbox itself failed to start a run (S7).
//!
//! A box that never starts must end as a recorded failure, never as the
//! command's own exit status: the agent would read an ordinary error, and
//! Guard would keep no outage record. Three things stand between the sink
//! and the command, and each says so in a fixed way when it fails:
//!
//! * the backend executable (`sandbox-exec`, `bwrap`) is checked before the
//!   launcher starts, so a missing or unusable one never spawns;
//! * the launcher exits 126 after writing [`LAUNCH_FAILED`] as its only line;
//! * the Linux launch helper, inside the box, exits 126 after writing
//!   [`REFUSED_LINE`] first when it cannot enforce the boundary;
//! * the backend writes its own name as the first word of standard error and
//!   exits with its own failure status: `sandbox-exec` 65 for a profile it
//!   cannot compile and 71 when it cannot apply the profile, `bwrap` 1 for
//!   any setup failure.
//!
//! A backend that set the box up and then could not find the program it was
//! asked to run reports a missing command, which is the command's own
//! ordinary error, not an outage. A command that prints the same
//! first line and exits with the same status is reported as an outage of
//! its own run, which ends it as a failure and records it; it cannot turn a
//! box failure into a success.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::super::{Failure, Outcome, SANDBOX_UNAVAILABLE};
use crate::restricted_linux_launch::REFUSED_LINE;

/// The reason code of a run the Linux launch helper refused to start.
pub(super) const BOUNDARY_UNAVAILABLE: &str = "linux_box_boundary_unavailable";

/// The launcher's message for a run it could not start.
pub(super) const LAUNCH_FAILED: &str =
    "Restricted pytest sandbox could not start; execution was not started";
/// The launcher's exit status for a run it could not start.
const LAUNCH_FAILED_EXIT: i32 = 126;
/// The backend's failure statuses and the first word of its error.
#[cfg(target_vendor = "apple")]
const BACKEND: (&[i32], &[u8]) = (&[65, 71], b"sandbox-exec: ");
#[cfg(not(target_vendor = "apple"))]
const BACKEND: (&[i32], &[u8]) = (&[1], b"bwrap: ");
/// What the backend writes after its name when the box is up and the
/// program it was given is missing.
#[cfg(target_vendor = "apple")]
const MISSING_PROGRAM: &[u8] = b"execvp() of ";
#[cfg(not(target_vendor = "apple"))]
const MISSING_PROGRAM: &[u8] = b"execvp ";

/// The failure a run the box never started ends with.
pub(super) fn failure() -> Failure {
    Failure::new(
        SANDBOX_UNAVAILABLE,
        "The workspace sandbox could not start, so the command did not run.",
    )
}

/// The failure a run the Linux launch helper refused to start ends with. It
/// carries the code alone; the helper's own line names the refused step.
pub(super) fn boundary_failure() -> Failure {
    Failure::new(
        BOUNDARY_UNAVAILABLE,
        "The Linux sandbox could not enforce its boundary, so the command did not run.",
    )
}

/// Refuse a backend whose executable is not an absolute path to an
/// executable file, before anything is spawned.
pub(super) fn preflight(backend: &[String]) -> Outcome<()> {
    let usable = backend.first().is_some_and(|program| {
        let program = Path::new(program);
        program.is_absolute()
            && std::fs::metadata(program).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
    });
    if usable {
        Ok(())
    } else {
        Err(failure())
    }
}

/// Whether a run that exited `code`, with `first` the start of what it
/// wrote to standard error, is one the box never started.
pub(super) fn never_started(code: i32, first: &[u8]) -> bool {
    let launcher = format!("{SANDBOX_UNAVAILABLE}: {LAUNCH_FAILED}");
    (code == LAUNCH_FAILED_EXIT && first.starts_with(launcher.as_bytes()))
        || (BACKEND.0.contains(&code)
            && first
                .strip_prefix(BACKEND.1)
                .is_some_and(|rest| !rest.starts_with(MISSING_PROGRAM)))
}

/// Whether the Linux launch helper refused to start the command. No other
/// platform has the helper, so there the line is the command's own output.
pub(super) fn boundary_refused(code: i32, first: &[u8]) -> bool {
    cfg!(target_os = "linux")
        && code == LAUNCH_FAILED_EXIT
        && first.starts_with(REFUSED_LINE.as_bytes())
}

#[cfg(test)]
#[path = "contained_workspace_sink_box_start_tests.rs"]
mod tests;
