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
const SUPERVISOR_GRACE: Duration = Duration::from_secs(1);

const IDENTITY_UNAVAILABLE: &str = "native_resident_process_identity_unavailable";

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
    let supervisor = supervisor_of(state);
    require_known(state)?;
    super::containment::wait_for_generation_containment(
        scope,
        digest,
        state.generation,
        &token,
        &[],
        Instant::now() + END_TIMEOUT,
    )?;
    wait_until_exited(state)?;
    if let Some((process_id, start_marker)) = supervisor {
        end_supervisor(process_id, &start_marker, &state.runtime_sha256)?;
    }
    #[cfg(unix)]
    crate::resident_endpoint::remove_exited_endpoint(scope, digest, state.generation);
    clear_restart_budget(state_base, scope, digest);
    Ok(())
}

/// Whether that exact process is proved to have ended. One that cannot be
/// identified has not been.
pub(crate) fn has_exited(state: &ResidentState) -> bool {
    // A frozen supervisor never collects it, so its id stays taken.
    #[cfg(target_os = "linux")]
    if crate::resident_process_identity::process_awaits_collection(state.process_id) {
        return true;
    }
    super::containment::state_resident_exited(state)
}

/// A process that was just ended cannot be identified for a moment before it
/// is gone, so wait for proof instead of taking the first look.
fn wait_until_exited(state: &ResidentState) -> Result<(), String> {
    let deadline = Instant::now() + SUPERVISOR_GRACE;
    while !has_exited(state) {
        if Instant::now() >= deadline {
            return Err(IDENTITY_UNAVAILABLE.to_owned());
        }
        std::thread::sleep(super::CLIENT_RETRY_DELAY);
    }
    Ok(())
}

/// Containment treats a process it cannot identify as gone and drops its
/// record. Here that would call a resident ended while it still holds the
/// lock, so one whose runtime file cannot be read any more is refused first.
fn require_known(state: &ResidentState) -> Result<(), String> {
    let known = crate::resident_state::validate_runtime_process_identity(
        state.process_id,
        &state.process_start_marker,
        &state.runtime_sha256,
    );
    if known.is_ok() || super::containment::state_resident_exited(state) {
        return Ok(());
    }
    Err(IDENTITY_UNAVAILABLE.to_owned())
}

/// Clear the pacing only under the startup lock and while no other resident is
/// published, as an ordinary stop does: a start that got there first has
/// already been counted.
fn clear_restart_budget(state_base: &Path, scope: &Path, digest: &str) {
    let deadline = Instant::now() + SUPERVISOR_GRACE;
    let Ok(Some(_startup)) =
        super::exit_record::quiesce_under_startup_lock(state_base, digest, scope, deadline)
    else {
        return;
    };
    if crate::resident_state::discover_states(scope, digest).is_ok_and(|left| left.is_empty()) {
        let _ = super::restart_budget::clear(scope);
    }
}

/// The resident's parent, only when it is this same runtime running as a
/// resident supervisor. Any other parent, such as a daemon, is left alone.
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

fn end_supervisor(process_id: u32, start_marker: &str, digest: &str) -> Result<(), String> {
    let deadline = Instant::now() + SUPERVISOR_GRACE;
    while Instant::now() < deadline {
        // An exited Windows process still has an identity while a handle is open.
        let running = crate::resident_process_identity::running_process_start_marker(process_id)
            .is_ok_and(|marker| marker == start_marker);
        let known = crate::resident_state::validate_runtime_process_identity(
            process_id,
            start_marker,
            digest,
        );
        if !running || known.is_err() {
            return Ok(());
        }
        std::thread::sleep(super::CLIENT_RETRY_DELAY);
    }
    super::containment::terminate_client_process(process_id, start_marker, digest, END_TIMEOUT)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::resident_process_identity::process_awaits_collection;

    #[test]
    fn an_ended_process_its_parent_has_not_collected_is_recognized() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        assert!(!process_awaits_collection(child.id()));
        child.kill().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !process_awaits_collection(child.id()) {
            assert!(Instant::now() < deadline, "not recognized");
            std::thread::sleep(Duration::from_millis(10));
        }
        child.wait().unwrap();
        assert!(!process_awaits_collection(child.id()));
    }
}
