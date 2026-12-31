#![forbid(unsafe_code)]

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

#[path = "managed_resident_client_delivery.rs"]
mod delivery;
#[path = "managed_resident_evidence_route.rs"]
mod evidence_route;
#[path = "managed_resident_store_fallback.rs"]
mod fallback;
#[path = "managed_resident_client_restart_wait.rs"]
mod restart_wait;
#[path = "managed_resident_start_wait.rs"]
mod start_wait;

use self::delivery::try_home_states;
use super::{containment, lease, restart_budget, CLIENT_RETRY_DELAY};
use crate::resident_diagnostics::{observe, Phase};
use crate::resident_state::{
    acquire_startup_lock, clear_stale_startup_lock, discover_home_states_prefer, next_generation,
    runtime_digest, state_scope,
};

/// Ask an existing policy owner without starting a replacement or interpreting
/// its reply in the caller. An uncertain delivery is terminal.
pub(crate) fn request_existing_owner(
    state_base: &Path,
    payload: &[u8],
    deadline: Instant,
) -> Result<Option<Vec<u8>>, String> {
    // Release the caller's storage gate even if a lease heartbeat is flushing.
    let client_lease = lease::acquire_until(state_base, deadline)?.finish_in_background();
    let digest = runtime_digest()?;
    try_home_states(state_base, payload, deadline, &digest, &client_lease, true)
}

/// Submit daemon evidence to this build's writer, starting it if the home is
/// provisioned and no other resident holds the owner lock.
pub(crate) fn request_evidence_owner(
    state_base: &Path,
    payload: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let client_lease = lease::acquire_until(state_base, deadline)?.finish_in_background();
    client_request_with_deadline_inner(
        state_base,
        payload,
        deadline,
        &client_lease,
        &mut None,
        true,
    )
}

// Ordinary startup may use the caller's remaining budget, never more than nine
// seconds, or twenty for a package launcher. Daemon lifecycle cold start may use the caller's budget up to the
// thirty-second ceiling in the parent module.
const CLIENT_START_TIMEOUT: Duration = Duration::from_millis(9_000);
const DAEMON_LIFECYCLE_START_TIMEOUT: Duration =
    Duration::from_millis(super::DAEMON_LIFECYCLE_TIMEOUT_CEILING_MS);
// Each owner-lock probe also runs discovery, so poll the exiting owner more
// slowly than the live-state retry loop.
const OWNER_RELEASE_POLL: Duration = Duration::from_millis(25);
// An exiting owner releases the lock within about a second of retiring its
// state, even with diagnostics draining; a holder past this is not exiting.
const OWNER_RELEASE_WAIT: Duration = Duration::from_secs(2);

fn startup_limit(payload: &[u8]) -> Duration {
    let value = crate::strict_json_value(payload).ok();
    match value
        .as_ref()
        .and_then(|value| value.get("operation")?.as_str())
    {
        Some("daemon_lifecycle_decide") => DAEMON_LIFECYCLE_START_TIMEOUT,
        // A package launcher waits for a service that is only starting; its
        // own budget says how long.
        Some("package_intent_parse") => super::client_timeout(payload).max(CLIENT_START_TIMEOUT),
        _ => CLIENT_START_TIMEOUT,
    }
}

fn live_evidence_command(envelope: &serde_json::Value) -> bool {
    envelope["operation"] == "hook_direct_evidence_commit"
        && (!envelope["request"]["batch"]["consumer"].is_null()
            || !envelope["request"]["batch"]["consumer_candidates"].is_null()
            || envelope["request"]["batch"]["observe_only"] == true)
}

fn opportunistic_config_command(envelope: &serde_json::Value) -> bool {
    matches!(
        envelope["operation"].as_str(),
        Some("guard_config_load" | "policy_effective")
    )
}

fn needs_same_live_runtime(envelope: &serde_json::Value) -> bool {
    live_evidence_command(envelope) || opportunistic_config_command(envelope)
}

fn swarm_lookup(envelope: &serde_json::Value) -> bool {
    envelope["operation"] == "swarm"
        && matches!(
            envelope["request"]["query"]["input"]["action"].as_str(),
            Some("launch_receipt" | "enrollment_target" | "sync_network_work")
        )
}

fn context_tool_watch(envelope: &serde_json::Value) -> bool {
    envelope["operation"] == "context_agent"
        && envelope["request"]["query"]["input"]["action"] == "watch"
}

/// Diagnostics and publication handoffs need the existing resident. Config
/// and policy commands can fall back to their one-shot equivalents.
fn requires_live_resident(envelope: &serde_json::Value) -> bool {
    envelope["operation"] == "resident_health"
        || needs_same_live_runtime(envelope)
        || swarm_lookup(envelope)
}

fn retain_live_failure(
    result: Result<Option<Vec<u8>>, String>,
    last_failure: &mut Option<String>,
) -> Result<Option<Vec<u8>>, String> {
    match result {
        Err(error) if error.starts_with("native_resident_live_request_failed:") => {
            *last_failure = Some(error);
            Ok(None)
        }
        other => other,
    }
}

/// What holds the home-wide owner lock, as far as discovery can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnerHolder {
    /// A live resident of this runtime, or discovery could not say.
    ThisRuntime,
    /// A live resident of another Guard install.
    OtherRuntime,
    /// No live resident: the holder already retired its generation file.
    Exiting,
}

/// Return once a spawned resident can take the home-wide owner lock.
///
/// A live resident from another Guard install holds the owner lock. A spawn
/// here could only fail on that lock, so name the owner at once instead of
/// spending the restart budget on it. A live resident of this runtime holding
/// the lock is unhealthy, not foreign: it keeps spending the budget so the
/// restart circuit still opens.
///
/// This client holds the startup lock, so the holder may also be a resident
/// that has retired its generation file and not yet released the lock on its
/// way out. A successor spawned in that window fails on the lock at once, and
/// the spawn wait then spends the whole startup limit on a resident that never
/// publishes. Only that holder is waited for, and for at most
/// `OWNER_RELEASE_WAIT` within `deadline`, before the owner is named.
fn await_owner_release(state_base: &Path, digest: &str, deadline: Instant) -> Result<(), String> {
    await_owner_release_with(
        state_base,
        deadline.min(Instant::now() + OWNER_RELEASE_WAIT),
        || owner_holder(state_base, digest),
    )
}

fn await_owner_release_with(
    state_base: &Path,
    release_deadline: Instant,
    mut holder: impl FnMut() -> OwnerHolder,
) -> Result<(), String> {
    loop {
        match super::acquire_managed_owner_lock(state_base) {
            Err(error) if error == "native_resident_owner_busy" => match holder() {
                OwnerHolder::ThisRuntime => return Ok(()),
                OwnerHolder::OtherRuntime => return Err(error),
                OwnerHolder::Exiting if Instant::now() >= release_deadline => return Err(error),
                OwnerHolder::Exiting => {}
            },
            probe => {
                drop(probe);
                return Ok(());
            }
        }
        thread::sleep(
            OWNER_RELEASE_POLL.min(release_deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn owner_holder(state_base: &Path, digest: &str) -> OwnerHolder {
    // An unreadable state keeps the old behaviour of spending the budget.
    match discover_home_states_prefer(state_base, Some(digest)) {
        Ok(states) => classify_owner_holder(states.iter().map(|(_, _, state)| state), digest),
        Err(_) => OwnerHolder::ThisRuntime,
    }
}

/// Discovery also returns states whose process has exited, so a state counts
/// as dead only when its process is provably gone or its PID now belongs to a
/// process with another start marker. A process that cannot be inspected
/// still counts as live.
fn classify_owner_holder<'a>(
    states: impl IntoIterator<Item = &'a crate::resident_state::ResidentState>,
    digest: &str,
) -> OwnerHolder {
    let mut holder = OwnerHolder::Exiting;
    for state in states.into_iter().filter(|state| state_may_be_live(state)) {
        if state.runtime_sha256 == digest {
            return OwnerHolder::ThisRuntime;
        }
        holder = OwnerHolder::OtherRuntime;
    }
    holder
}

fn state_may_be_live(state: &crate::resident_state::ResidentState) -> bool {
    use crate::resident_state::{process_is_definitively_gone, process_start_marker};
    if process_is_definitively_gone(state.process_id).unwrap_or(false) {
        return false;
    }
    process_start_marker(state.process_id).map_or(true, |marker| {
        crate::constant_time_eq(marker.as_bytes(), state.process_start_marker.as_bytes())
    })
}

/// Send within the caller's budget and retain bounded prior recovery diagnostics.
pub(super) fn client_request_with_deadline(
    state_base: &Path,
    payload: &[u8],
    overall_deadline: Instant,
    client_lease: &lease::ClientLease,
) -> Result<Vec<u8>, String> {
    let grant = crate::local_cli_hook_grant_plan::prepare(payload);
    let payload = grant.as_deref().unwrap_or(payload);
    let handoff = crate::resident_hook_handoff::prepare(payload)?;
    let payload = handoff
        .as_ref()
        .map_or(payload, |plan| plan.payload.as_slice());
    let mut last_failure = None;
    let mut result = client_request_with_deadline_inner(
        state_base,
        payload,
        overall_deadline,
        client_lease,
        &mut last_failure,
        false,
    );
    let retry_deadline = result
        .as_ref()
        .err()
        .filter(|error| error.as_str() == restart_budget::CIRCUIT_OPEN)
        .and_then(|_| restart_wait::wait_if_budgeted(state_base, payload, overall_deadline));
    if let Some(deadline) = retry_deadline {
        result = client_request_with_deadline_inner(
            state_base,
            payload,
            deadline,
            client_lease,
            &mut last_failure,
            false,
        );
    }
    if let Some(plan) = &handoff {
        result = result.and_then(|reply| plan.project(reply));
    }
    if grant.is_some() {
        result = result.map(|reply| {
            crate::local_cli_hook_grant_plan::project(payload, &reply)
                .unwrap_or_else(crate::local_cli_hook_grant_plan::rejected)
        });
    }
    let result = result.map(|reply| {
        crate::codex_request_resume_worker::project(payload, &reply, overall_deadline)
            .unwrap_or(reply)
    });
    result.inspect_err(|_| {
        if let Some(cause) = last_failure.as_deref() {
            // Keep the finite wire error vocabulary unchanged. The native CLI
            // exposes this bounded diagnostic separately on stderr, followed
            // by the original registered failure from main(). No request data
            // or filesystem paths are included.
            crate::runtime_output::stderr_line(format_args!(
                "native_resident_recovery_previous_failure={cause}"
            ));
        }
    })
}

/// Discover or start a resident, giving failed containment precedence over request errors.
fn client_request_with_deadline_inner(
    state_base: &Path,
    payload: &[u8],
    overall_deadline: Instant,
    client_lease: &lease::ClientLease,
    last_failure: &mut Option<String>,
    preserve_evidence_owner: bool,
) -> Result<Vec<u8>, String> {
    // Keep the caller's budget intact. Windows spawn already has
    // CLIENT_START_TIMEOUT; shrinking every live request by 300ms makes the
    // 250ms command-model SLO miss the ready serve entirely.
    if Instant::now() >= overall_deadline {
        return Err("native_client_deadline_exceeded".to_owned());
    }
    // The runtime scope is only needed to start a resident, so a request a
    // live resident answers skips creating and checking it.
    let (digest, _update_lock) = observe(Phase::ClientPrepare, || -> Result<_, String> {
        let digest = runtime_digest()?;
        let update_lock = crate::resident_update_lock::acquire_shared(state_base, &digest)?;
        Ok((digest, update_lock))
    })?;
    if let Some(answer) = crate::runner_authority_op::client_identity(state_base, payload) {
        return answer;
    }
    if let Some(answer) = crate::hook_adapter_op::codex_live_input::client_projection(payload) {
        return answer;
    }
    let mut ask_owner = || {
        retain_live_failure(
            try_home_states(
                state_base,
                payload,
                overall_deadline,
                &digest,
                client_lease,
                preserve_evidence_owner,
            ),
            last_failure,
        )
    };
    if let Some(response) = observe(Phase::ClientDiscovery, &mut ask_owner)? {
        return Ok(response);
    }
    if let Ok(envelope) = crate::strict_json_value(payload) {
        if context_tool_watch(&envelope) {
            // A metadata poll cannot start a resident. Keep an uncertain
            // delivery distinct from absence so it can retry silently.
            return Err(last_failure
                .take()
                .unwrap_or_else(|| "native_resident_not_serving".to_owned()));
        }
        if requires_live_resident(&envelope) {
            return Err("native_resident_not_serving".to_owned());
        }
    }
    if Instant::now() >= overall_deadline {
        return Err("native_client_deadline_exceeded".to_owned());
    }
    if preserve_evidence_owner {
        crate::policy_store::read_verifier_key(state_base)?;
    }
    let scope = observe(Phase::ClientPrepare, || state_scope(state_base, &digest))?;
    // Older per-digest launchers left their startup marker in the runtime
    // scope.  Retire only an authenticated stale marker before taking the
    // home-wide lock; a live marker remains an active startup signal.
    let mut lock = observe(Phase::ClientStartupLock, || -> Result<_, String> {
        let _ = clear_stale_startup_lock(&scope, &digest)?;
        let mut lock = acquire_startup_lock(state_base)?;
        if lock.is_none() && clear_stale_startup_lock(state_base, &digest)? {
            lock = acquire_startup_lock(state_base)?;
        }
        Ok(lock)
    })?;
    if lock.is_none() {
        let response = observe(
            Phase::ClientStartupWait,
            || -> Result<Option<Vec<u8>>, String> {
                let deadline = overall_deadline.min(Instant::now() + startup_limit(payload));
                while Instant::now() < deadline {
                    if let Some(response) = ask_owner()? {
                        return Ok(Some(response));
                    }
                    thread::sleep(
                        CLIENT_RETRY_DELAY.min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
                if clear_stale_startup_lock(state_base, &digest)? {
                    lock = acquire_startup_lock(state_base)?;
                }
                Ok(None)
            },
        )?;
        if let Some(response) = response {
            return Ok(response);
        }
    }
    let _startup_lock = lock.ok_or_else(|| "native_resident_start_in_progress".to_owned())?;
    if Instant::now() >= overall_deadline {
        return Err("native_client_deadline_exceeded".to_owned());
    }
    if let Some(response) = observe(Phase::ClientDiscovery, &mut ask_owner)? {
        return Ok(response);
    }
    let (generation, token, mut spawned) = observe(Phase::ClientSpawn, || -> Result<_, String> {
        await_owner_release(
            state_base,
            &digest,
            overall_deadline.min(Instant::now() + startup_limit(payload)),
        )?;
        restart_budget::consume_for_spawn(state_base, &scope, overall_deadline)?;
        let generation = next_generation(&scope, &digest)?;
        let mut token = [0u8; crate::AUTH_TOKEN_BYTES];
        getrandom::fill(&mut token).map_err(|_| "native_client_random_failed".to_owned())?;
        let spawned = containment::spawn_managed_for_owner(
            state_base,
            generation,
            &digest,
            &token,
            std::process::id(),
            overall_deadline,
        )?;
        // There is a resident now, so this is the point where the day gains a
        // start. Recorded without waiting for the journal's lock: the client's
        // deadline still has the startup wait to pay for, and a lost count is
        // worth less than the wait it would have cost.
        super::lifecycle_journal::record_without_waiting(
            &scope,
            super::lifecycle_journal::Event::Started,
        );
        Ok((generation, token, spawned))
    })?;
    let deadline = overall_deadline.min(Instant::now() + startup_limit(payload));
    let request_result = observe(Phase::ClientSpawnWait, || {
        start_wait::wait_for_response(&mut spawned, deadline, ask_owner)
    });
    start_wait::finish_request(
        request_result,
        preserve_evidence_owner,
        spawned,
        start_wait::reap_writer,
        |mut spawned| {
            containment::abort_spawned_managed(
                &mut spawned,
                &scope,
                &digest,
                generation,
                &token,
                overall_deadline,
            )
        },
    )
}

#[cfg(test)]
#[path = "managed_resident_client_startup_tests.rs"]
mod startup_limit_tests;

#[cfg(test)]
#[path = "managed_resident_live_failure_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "managed_resident_codex_prepare_tests.rs"]
mod codex_prepare_tests;
