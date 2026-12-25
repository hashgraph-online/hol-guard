#![forbid(unsafe_code)]

//! Ends a resident that is alive but no longer answers anything.
//!
//! A frozen resident keeps the home-wide owner lock, so no replacement can
//! start, and it cannot accept the authenticated stop. Its caller has already
//! watched it stay silent; this ends exactly that process, proven by process
//! id, start marker and runtime digest, and starts nothing.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::resident_state::{token_from_state, ResidentState};

/// How long the process may take to be gone after it was ended.
/// Short enough that a repair waiting for the whole recovery still hears back.
const END_TIMEOUT: Duration = Duration::from_secs(3);
/// How long its supervisor may take to notice, record the exit and leave.
#[cfg(unix)]
const SUPERVISOR_GRACE: Duration = Duration::from_secs(1);

/// End the resident `state` names, retire its record, and end a supervisor
/// that is frozen with it. The restart pacing its silence ran up is cleared,
/// so the next request may start a replacement at once.
pub(crate) fn end_unresponsive(
    state_base: &Path,
    scope: &Path,
    digest: &str,
    state: &ResidentState,
) -> Result<(), String> {
    let token = token_from_state(state)?;
    // Read before the resident ends: its parent is unknown afterwards.
    #[cfg(unix)]
    let supervisor = supervisor_of(state);
    super::containment::wait_for_generation_containment(
        scope,
        digest,
        state.generation,
        &token,
        &[],
        Instant::now() + END_TIMEOUT,
    )?;
    #[cfg(unix)]
    if let Some((process_id, start_marker)) = supervisor {
        end_supervisor(process_id, &start_marker, &state.runtime_sha256)?;
    }
    let _ = super::reset_restart_budget(state_base);
    Ok(())
}

/// The resident's parent, only when it is this same runtime running as a
/// resident supervisor. Any other parent, such as a daemon, is left alone.
#[cfg(unix)]
fn supervisor_of(state: &ResidentState) -> Option<(u32, String)> {
    let parent = crate::resident_process_identity::process_parent_id(state.process_id)?;
    if parent <= 1 || parent == std::process::id() {
        return None;
    }
    let start_marker = crate::resident_state::process_start_marker(parent).ok()?;
    crate::resident_state::validate_runtime_process_identity(
        parent,
        &start_marker,
        &state.runtime_sha256,
    )
    .ok()?;
    (crate::resident_process_identity::process_mode(parent)? == "supervise-managed")
        .then_some((parent, start_marker))
}

#[cfg(unix)]
fn end_supervisor(process_id: u32, start_marker: &str, digest: &str) -> Result<(), String> {
    let deadline = Instant::now() + SUPERVISOR_GRACE;
    while Instant::now() < deadline {
        if crate::resident_state::validate_runtime_process_identity(
            process_id,
            start_marker,
            digest,
        )
        .is_err()
        {
            return Ok(());
        }
        std::thread::sleep(super::CLIENT_RETRY_DELAY);
    }
    super::containment::terminate_client_process(process_id, start_marker, digest, END_TIMEOUT)
}
