#![forbid(unsafe_code)]

#[cfg(not(windows))]
use std::io::Write;
use std::path::Path;
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[path = "managed_resident_client_stream.rs"]
mod client_stream;
#[path = "managed_resident_client_timeout.rs"]
mod client_timeout_policy;
pub(crate) use client_timeout_policy::{client_timeout, DAEMON_LIFECYCLE_TIMEOUT_CEILING_MS};
#[path = "managed_resident_containment.rs"]
mod containment;
#[path = "managed_resident_handoff.rs"]
mod handoff;
pub(crate) use handoff::answer_shutdown;
#[path = "managed_resident_handoff_record.rs"]
mod handoff_record;
#[path = "managed_resident_lease.rs"]
mod lease;
#[path = "managed_resident_liveness.rs"]
mod liveness;
use liveness::combine_liveness;
#[cfg(test)]
use liveness::managed_owner_liveness;
#[path = "managed_resident_stop_snapshot.rs"]
mod stop_snapshot;
use lease::client_request_with_lease;
pub(crate) use lease::{client_request, HeldLease};
#[path = "managed_resident_client_request.rs"]
mod client_request_flow;
#[path = "managed_resident_transport.rs"]
mod managed_resident_transport;
#[cfg(windows)]
#[path = "managed_resident_windows.rs"]
mod managed_resident_windows;
#[path = "managed_resident_owner_lock.rs"]
mod owner_lock;
#[path = "managed_resident_prewarm.rs"]
mod prewarm_lane;
pub(crate) use owner_lock::ManagedOwnerLock;
#[path = "managed_resident_exit.rs"]
mod exit_record;
#[path = "resident_lifecycle_journal.rs"]
mod lifecycle_journal;
#[path = "resident_private_file.rs"]
pub(crate) mod private_file;
#[path = "resident_requested_stop.rs"]
mod requested_stop;
#[path = "resident_failure_log.rs"]
mod resident_failure_log;
pub(crate) use lifecycle_journal::lifecycle_health;
#[path = "resident_state_retirement.rs"]
mod resident_state_retirement;
#[path = "resident_restart_budget.rs"]
mod restart_budget;

#[cfg(all(test, unix))]
const MANAGED_OWNER_LOCK_FILE_NAME: &str = owner_lock::MANAGED_OWNER_LOCK_FILE_NAME;

use crate::resident_state::{
    discover_home_states_prefer, process_start_marker, runtime_digest, state_scope,
    token_from_state,
};

pub(crate) fn client_stream(state_base: &Path) -> Result<(), String> {
    client_stream::run(state_base)
}

/// Start this runtime's resident, if no client is already holding one, and
/// keep it up for a bounded window so a session's first hook does not pay
/// for the start. `managed_resident_prewarm.rs` has the whole contract.
pub(crate) fn prewarm(state_base: &Path, restarted: Option<&str>) -> Result<(), String> {
    prewarm_lane::run(state_base, restarted)
}

const MANAGED_IDLE_TIMEOUT: Duration = Duration::from_secs(60 * 60);
const MANAGED_STOP_TIMEOUT: Duration = Duration::from_secs(2);
const CLIENT_RETRY_DELAY: Duration = Duration::from_millis(5);
static MANAGED_SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

fn client_request_with_deadline(
    state_base: &Path,
    payload: &[u8],
    overall_deadline: Instant,
    client_lease: &lease::ClientLease,
) -> Result<Vec<u8>, String> {
    client_request_flow::client_request_with_deadline(
        state_base,
        payload,
        overall_deadline,
        client_lease,
    )
}

pub(crate) fn acquire_managed_owner_lock(
    scope: &Path,
) -> Result<owner_lock::ManagedOwnerLock, String> {
    owner_lock::acquire(scope)
}

pub(crate) fn request_shutdown() {
    MANAGED_SHUTDOWN_REQUESTED.store(true, Ordering::Release);
}

pub(crate) fn shutdown_response_sent() {}

fn shutdown_requested() -> bool {
    MANAGED_SHUTDOWN_REQUESTED.load(Ordering::Acquire)
}

pub(crate) fn stop_managed(state_base: &Path, retire_clients: bool) -> Result<(), String> {
    stop_managed_generation(state_base, retire_clients, None, MANAGED_STOP_TIMEOUT)
}

/// [`stop_managed`], limited to the resident `expected` names by process id and
/// start marker when given, and allowing `timeout` for the stop to finish.
pub(crate) fn stop_managed_generation(
    state_base: &Path,
    retire_clients: bool,
    expected: Option<(u32, &str)>,
    timeout: Duration,
) -> Result<(), String> {
    // Materialize the private runtime scope even without resident state, so
    // stop can initialize it before publishing test or recovery state.
    let digest = runtime_digest()?;
    let runtime_scope = state_scope(state_base, &digest)?;
    let request = handoff::STOP_SHUTDOWN_REQUEST;
    let deadline = Instant::now() + timeout;
    let states = discover_home_states_prefer(state_base, Some(&digest))?;
    if states.is_empty() {
        if retire_clients {
            lease::retire_clients_for_update(state_base, &digest, deadline)?;
        }
        exit_record::wait_for_scope_quiesce(&runtime_scope, deadline);
        return Err("native_resident_stop_unavailable".to_owned());
    }
    let Some((scope, digest, state)) = select_stop_state(states, expected) else {
        return Err("native_resident_generation_changed".to_owned());
    };
    if retire_clients {
        lease::retire_clients_for_update(state_base, &digest, deadline)?;
    }
    let stopped = stop_snapshot::capture_for_stop(&scope, &digest, &state, retire_clients)?;
    let token = token_from_state(&state)?;
    let identity = crate::resident_client::ExpectedProcessIdentity {
        process_id: state.process_id,
        start_marker: &state.process_start_marker,
        runtime: crate::resident_client::ExpectedRuntime::Digest(&state.runtime_sha256),
    };
    if send_stop(&state, &token, request, &identity, deadline) {
        stop_snapshot::wait_for_stop(&scope, &digest, deadline, &stopped, &state, retire_clients)?;
        // The children are gone; clear the budget only under the startup
        // lock, since a start that got there first has already charged it.
        let startup =
            exit_record::quiesce_under_startup_lock(state_base, &digest, &scope, deadline)?;
        if startup.is_some() && crate::resident_state::discover_states(&scope, &digest)?.is_empty()
        {
            let _ = restart_budget::clear(&scope);
        }
        return Ok(());
    }
    // Clean up after a resident that died without a shutdown request, so
    // the next stop reports an empty scope instead of a stale generation.
    containment::retire_exited_states(&scope, &digest)?;
    // A resident that already exited on its own can leave its supervisor
    // still writing in the scope; "nothing to stop" must not race it.
    exit_record::wait_for_scope_quiesce(&scope, deadline);
    Err("native_resident_stop_unavailable".to_owned())
}

/// Send the shutdown request, retrying a retryable refusal such as a full
/// queue until the deadline, so a burst is not mistaken for an accepted stop
/// that then never happens. Returns whether the resident accepted it.
fn send_stop(
    state: &crate::resident_state::ResidentState,
    token: &[u8],
    request: &[u8],
    identity: &crate::resident_client::ExpectedProcessIdentity<'_>,
    deadline: Instant,
) -> bool {
    let pause = crate::resident_protocol::REFUSAL_RETRY_PAUSE;
    loop {
        let Ok(reply) = crate::resident_client::send_request_for_digest(
            &state.transport,
            &state.endpoint,
            token,
            request,
            deadline.saturating_duration_since(Instant::now()),
            identity,
        ) else {
            return false;
        };
        if !crate::resident_protocol::is_retryable_refusal(&reply) {
            return true;
        }
        if deadline.saturating_duration_since(Instant::now()) <= pause {
            return false;
        }
        std::thread::sleep(pause);
    }
}

/// Select the authenticated discovery record for the checked identity, even
/// when an older record in the preferred runtime scope sorts first.
fn select_stop_state(
    states: Vec<(
        std::path::PathBuf,
        String,
        crate::resident_state::ResidentState,
    )>,
    expected: Option<(u32, &str)>,
) -> Option<(
    std::path::PathBuf,
    String,
    crate::resident_state::ResidentState,
)> {
    states
        .into_iter()
        .find(|(_, _, state)| names_resident(expected, state))
}

/// Whether `state` is the resident `expected` names, or any resident when no
/// identity is given. A replacement started since has a different marker.
fn names_resident(
    expected: Option<(u32, &str)>,
    state: &crate::resident_state::ResidentState,
) -> bool {
    expected
        .is_none_or(|(id, marker)| state.process_id == id && state.process_start_marker == marker)
}

/// Forget the crash-loop history of this runtime's resident so the next
/// request may start it immediately.  This only lifts the restart pacing; the
/// resident itself is still started by the normal authenticated client path.
pub(crate) fn reset_restart_budget(state_base: &Path) -> Result<(), String> {
    let digest = runtime_digest()?;
    let scope = state_scope(state_base, &digest)?;
    restart_budget::clear(&scope)
}

pub(crate) fn serve_managed(
    state_base: &Path,
    generation: u64,
    owner_process_id: u32,
    expected_digest: &str,
) -> Result<(), String> {
    MANAGED_SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    let entered = Instant::now();
    let startup_started = crate::resident_diagnostics::enabled().then_some(entered);
    // Decode the command program during the self-check; admission waits on its OnceLock.
    thread::spawn(|| {
        let _ = guard_command::native_command_program::packaged_command_program();
    });
    if generation == 0 || owner_process_id == 0 || runtime_digest()? != expected_digest {
        return Err("native_resident_runtime_identity_mismatch".to_owned());
    }
    let owner_start_marker = process_start_marker(owner_process_id)?;
    let scope = state_scope(state_base, expected_digest)?;
    let owner_lock = acquire_managed_owner_lock(state_base)?;
    // Discovery metadata is loaded in bounded pages only when requested.
    // Initialize before fallible policy startup so every client can see a
    // resident still starting. This guard drops before owner_lock on all exits.
    let _diagnostic_lifetime =
        crate::resident_diagnostics::install_managed_sink(state_base, &owner_lock);
    crate::resident_diagnostics::start(crate::resident_diagnostics::Phase::ResidentStartup);
    let startup = (|| -> Result<_, String> {
        let policy_store = std::sync::Arc::new(
            crate::policy_store::PolicySnapshotStore::new_with_resident_generation(
                state_base,
                expected_digest,
                generation,
            )?,
        );
        let token = crate::read_resident_auth_token()?;
        let owner_alive = combine_liveness(
            state_base,
            owner_process_id,
            owner_start_marker,
            expected_digest,
        );
        Ok((policy_store, token, owner_alive))
    })();
    if let Some(started) = startup_started {
        crate::resident_diagnostics::finish_since(
            crate::resident_diagnostics::Phase::ResidentStartup,
            if startup.is_ok() {
                crate::resident_diagnostics::Status::Ok
            } else {
                crate::resident_diagnostics::Status::Error
            },
            started,
        );
    }
    let (policy_store, token, owner_alive) = startup?;
    let ready = || lifecycle_journal::record_ready_in_background(&scope, entered.elapsed());
    let served = if cfg!(unix) {
        managed_resident_transport::serve_unix_managed(
            (&scope, &owner_lock),
            policy_store,
            generation,
            owner_process_id,
            expected_digest,
            token,
            owner_alive,
            ready,
        )
    } else {
        managed_resident_transport::serve_loopback_managed(
            &scope,
            policy_store,
            generation,
            owner_process_id,
            expected_digest,
            token,
            owner_alive,
            ready,
        )
    };
    // The serve loops end on a `shutdown` operation by returning, so a requested stop reaches
    // the supervisor as a clean exit and nothing else. Leave the note here, where the reason is
    // still known, named after this process so the supervisor that reaps it reads this run's
    // note and no other, and does not charge a stop it was asked for to the crash-loop budget.
    if served.is_ok() && shutdown_requested() {
        let _ = requested_stop::record(&scope, std::process::id());
    }
    served
}

pub(crate) fn supervise_managed(
    state_base: &Path,
    generation: u64,
    expected_digest: &str,
) -> Result<(), String> {
    let owner_process_id =
        crate::resident_state::parent_process_id().unwrap_or_else(std::process::id);
    supervise_managed_for_owner(state_base, generation, expected_digest, owner_process_id)
}

pub(crate) fn supervise_managed_for_owner(
    state_base: &Path,
    generation: u64,
    expected_digest: &str,
    owner_process_id: u32,
) -> Result<(), String> {
    if generation == 0 || runtime_digest()? != expected_digest {
        return Err("native_resident_runtime_identity_mismatch".to_owned());
    }
    let token = crate::read_resident_auth_token()?;
    #[cfg(windows)]
    return managed_resident_windows::supervise_managed(
        state_base,
        generation,
        expected_digest,
        owner_process_id,
        &token,
    );
    #[cfg(not(windows))]
    {
        let executable = std::env::current_exe()
            .map_err(|_| "native_resident_runtime_path_failed".to_owned())?;
        // Resolve the scope and claim it first: a failure here must leave
        // no serving child, and a stop must see this supervisor inside the
        // scope from before the spawn until its exit record is written.
        let supervised = exit_record::supervised_scope(state_base, expected_digest)?;
        let mut child = Command::new(&executable);
        child
            .arg("serve-managed")
            .arg("--state-dir")
            .arg(state_base)
            .arg("--generation")
            .arg(generation.to_string())
            .arg("--owner-process-id")
            .arg(std::process::id().to_string())
            .arg("--runtime-sha256")
            .arg(expected_digest)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            // Keep the stderr of a resident whose one-shot client is already
            // gone, so a denied tool call leaves its cause in the scope.
            .stderr(Stdio::piped());
        // Keep the serving child in the supervisor's group for joint containment.
        let started = Instant::now();
        let mut child = child
            .spawn()
            .map_err(|_| "native_resident_spawn_failed".to_owned())?;
        // Held across the wait: it is how the exit record tells this child's
        // requested-stop note from one left by a run this supervisor did not
        // start.
        let child_process_id = child.id();
        let stderr_record = exit_record::capture_resident_stderr(&mut child);
        let mut liveness_writer = child
            .stdin
            .take()
            .ok_or_else(|| "native_resident_spawn_stdin_failed".to_owned())?;
        liveness_writer
            .write_all(containment::hex_token(&token).as_bytes())
            .and_then(|()| liveness_writer.write_all(b"\n"))
            .and_then(|()| liveness_writer.flush())
            .map_err(|_| "native_resident_spawn_auth_failed".to_owned())?;
        let child_done = Arc::new(AtomicBool::new(false));
        let watcher = spawn_owner_lease_watcher(
            executable,
            state_base,
            expected_digest,
            owner_process_id,
            liveness_writer,
            Arc::clone(&child_done),
        );
        let status = child
            .wait()
            .map_err(|_| "native_resident_supervisor_wait_failed".to_owned())?;
        let ran_for = started.elapsed();
        child_done.store(true, Ordering::Release);
        let _ = watcher.join();
        exit_record::record_supervised_run(
            supervised,
            stderr_record,
            status,
            ran_for,
            child_process_id,
        );
        if status.success() {
            Ok(())
        } else {
            Err("native_resident_managed_exit_failed".to_owned())
        }
    }
}

/// Hold the serving child's stdin until its owner has exited and no client of
/// this runtime has held a lease for `LEASE_EXPIRY`, then close it so the child
/// sees EOF and shuts down. Without this an ownerless resident lingers until
/// its idle timeout.
fn spawn_owner_lease_watcher<W: Send + 'static>(
    executable: std::path::PathBuf,
    state_base: &Path,
    expected_digest: &str,
    owner_process_id: u32,
    liveness_writer: W,
    child_done: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    let owner_start_marker = process_start_marker(owner_process_id).ok();
    let watcher_base = state_base.to_owned();
    let watcher_digest = expected_digest.to_owned();
    thread::spawn(move || {
        let mut no_lease_since = None;
        loop {
            if child_done.load(Ordering::Acquire) {
                break;
            }
            if crate::resident_process_identity::executable_missing(&executable) {
                break;
            }
            let owner_alive = owner_start_marker.as_deref().is_some_and(|expected| {
                crate::resident_process_identity::running_process_start_marker(owner_process_id)
                    .is_ok_and(|actual| actual == expected)
            });
            if owner_alive || lease::any_live(&watcher_base, &watcher_digest) {
                no_lease_since = None;
            } else {
                let started = no_lease_since.get_or_insert_with(Instant::now);
                if started.elapsed() >= lease::LEASE_EXPIRY {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
        drop(liveness_writer);
    })
}

pub(crate) fn parse_generation(value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|generation| *generation > 0)
        .ok_or_else(|| "native_resident_generation_invalid".to_owned())
}

pub(crate) fn parse_process_id(value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .ok()
        .filter(|process_id| *process_id > 0)
        .ok_or_else(|| "native_resident_owner_process_invalid".to_owned())
}

#[cfg(test)]
use client_stream::{
    read_frame as read_client_stream_frame, write_frame as write_client_stream_frame,
};
#[cfg(test)]
#[path = "managed_resident_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "managed_resident_client_timeout_tests.rs"]
mod client_timeout_tests;
#[cfg(test)]
#[path = "managed_resident_identity_tests.rs"]
mod identity_tests;
