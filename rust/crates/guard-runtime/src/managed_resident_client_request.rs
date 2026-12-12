#![forbid(unsafe_code)]

#[cfg(any(unix, windows))]
use std::borrow::Cow;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

#[path = "managed_resident_evidence_route.rs"]
mod evidence_route;
#[path = "managed_resident_store_fallback.rs"]
mod fallback;
#[path = "managed_resident_client_restart_wait.rs"]
mod restart_wait;
#[path = "managed_resident_start_wait.rs"]
mod start_wait;

use super::handoff_record::Retirement;
use super::{containment, handoff, handoff_record, lease, restart_budget, CLIENT_RETRY_DELAY};
use crate::resident_diagnostics::{note, observe, Phase};
use crate::resident_state::{
    acquire_startup_lock, clear_stale_startup_lock, discover_home_states_prefer, next_generation,
    runtime_digest, state_scope, token_from_state, validate_package_process_identity,
    validate_runtime_process_identity,
};

// Ordinary startup may use the caller's remaining budget, never more than nine
// seconds. Daemon lifecycle cold start may use the caller's budget up to the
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

/// Diagnostics and publication handoffs need the existing resident. Config
/// and policy commands can fall back to their one-shot equivalents.
fn requires_live_resident(payload: &[u8]) -> bool {
    crate::strict_json_value(payload).is_ok_and(|envelope| {
        envelope["operation"] == "resident_health"
            || needs_same_live_runtime(&envelope)
            || swarm_lookup(&envelope)
    })
}

fn try_live_or_restart(
    state_base: &Path,
    payload: &[u8],
    deadline: Instant,
    preferred_digest: &str,
    client_lease: &lease::ClientLease,
    last_failure: &mut Option<String>,
) -> Result<Option<Vec<u8>>, String> {
    retain_live_failure(
        try_home_states(
            state_base,
            payload,
            deadline,
            preferred_digest,
            client_lease,
        ),
        last_failure,
    )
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

/// What asking one discovered resident came to.
enum StateOutcome {
    Answered(Vec<u8>),
    /// This resident cannot answer; try the next one.
    Next,
    /// The deadline passed before it was asked.
    Expired,
}

fn try_home_states(
    state_base: &Path,
    payload: &[u8],
    deadline: Instant,
    preferred_digest: &str,
    client_lease: &lease::ClientLease,
) -> Result<Option<Vec<u8>>, String> {
    let runtime_digest = runtime_digest()?;
    // A long-lived client asks the resident that answered it last before
    // listing the home again. Discovery re-reads and re-checks every state
    // file, which costs far more than the request on a loaded host, and a
    // stream sends several requests per hook. The warm resident gets the same
    // process, endpoint and token checks as a discovered one; a resident that
    // retired its state file, or fails any check, sends this request back
    // through discovery.
    if let Some(warm) = client_lease.take_warm() {
        if warm.state.runtime_sha256 == runtime_digest
            && crate::resident_state::state_file_present(&warm.scope, warm.state.generation)
        {
            match try_state(
                state_base,
                payload,
                deadline,
                &runtime_digest,
                &warm.scope,
                &warm.state,
            )? {
                StateOutcome::Answered(reply) => {
                    note("client_state_warm", 1);
                    client_lease.keep_warm(warm);
                    return Ok(Some(reply));
                }
                StateOutcome::Expired => return Ok(None),
                StateOutcome::Next => note("client_state_warm_missed", 1),
            }
        }
    }
    let states = discover_home_states_prefer(state_base, Some(preferred_digest))?;
    note("client_states", states.len());
    for (scope, _digest, state) in states {
        match try_state(
            state_base,
            payload,
            deadline,
            &runtime_digest,
            &scope,
            &state,
        )? {
            StateOutcome::Answered(reply) => {
                if state.runtime_sha256 == runtime_digest {
                    client_lease.keep_warm(lease::WarmResident { scope, state });
                }
                return Ok(Some(reply));
            }
            StateOutcome::Expired => return Ok(None),
            StateOutcome::Next => {}
        }
    }
    Ok(None)
}

fn try_state(
    state_base: &Path,
    payload: &[u8],
    deadline: Instant,
    runtime_digest: &str,
    scope: &Path,
    state: &crate::resident_state::ResidentState,
) -> Result<StateOutcome, String> {
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Ok(StateOutcome::Expired);
    }
    let same_runtime = runtime_digest == state.runtime_sha256;
    let mut foreign_request = (!same_runtime)
        .then(|| crate::strict_json_value(payload).ok())
        .flatten();
    if foreign_request
        .as_ref()
        .is_some_and(needs_same_live_runtime)
    {
        // These operations require this runtime and must leave other peers running.
        return Ok(StateOutcome::Next);
    }
    // An authenticated older resident may own the snapshot or launch.
    // Query it without retiring it, even if it rejects the lookup.
    let foreign_lookup = foreign_request.as_ref().is_some_and(swarm_lookup);
    // Hand the home over from an older resident nothing of its runtime
    // still uses; this client then starts its own resident.
    if !foreign_lookup
        && handoff::retire_orphaned_foreign_resident(
            state_base,
            scope,
            state,
            runtime_digest,
            deadline,
        )
    {
        note("client_state_foreign_retired", 1);
        handoff_record::record(
            state_base,
            runtime_digest,
            &state.runtime_sha256,
            Retirement::Orphaned,
        );
        return Ok(StateOutcome::Next);
    }
    if observe(Phase::ClientIdentity, || {
        if same_runtime {
            validate_package_process_identity(state.process_id, &state.process_start_marker)
        } else {
            validate_runtime_process_identity(
                state.process_id,
                &state.process_start_marker,
                &state.runtime_sha256,
            )
        }
    })
    .is_err()
    {
        return Ok(StateOutcome::Next);
    }
    let token = token_from_state(state)?;
    let identity = crate::resident_client::ExpectedProcessIdentity {
        process_id: state.process_id,
        start_marker: &state.process_start_marker,
        runtime: if same_runtime {
            crate::resident_client::ExpectedRuntime::Package
        } else {
            crate::resident_client::ExpectedRuntime::Digest(&state.runtime_sha256)
        },
    };
    // The launcher advertised its own capability. A live peer owned by an
    // older launcher still needs the established request schema.
    let foreign_hook = foreign_request
        .as_mut()
        .map(crate::resident_hook_edge_envelope::for_foreign_peer)
        .transpose()?
        .flatten();
    let payload = foreign_hook.as_deref().unwrap_or(payload);
    if !same_runtime && handoff::requires_own_runtime(payload) {
        // Never let another runtime's resident judge this request: ask it
        // to make way so this client starts a resident of its own.
        if handoff::retire_foreign_resident_for_request(
            scope,
            state,
            runtime_digest,
            payload,
            deadline,
        ) {
            note("client_state_foreign_retired_for_request", 1);
            handoff_record::record(
                state_base,
                runtime_digest,
                &state.runtime_sha256,
                Retirement::Rejected,
            );
            return Ok(StateOutcome::Next);
        }
        // The foreign resident would not make way for a request only this
        // runtime may answer, because its own clients still use it.
        return Err(format!(
            "native_resident_live_request_failed:{}",
            handoff::SHUTDOWN_REFUSED_IN_USE
        ));
    }
    #[cfg(any(unix, windows))]
    let compatible_payload = if same_runtime {
        Cow::Borrowed(payload)
    } else {
        foreign_publication_payload(payload)?
    };
    #[cfg(any(unix, windows))]
    let payload = compatible_payload.as_ref();
    let submission = evidence_route::Submission::prepare(payload)?;
    let payload = submission
        .as_ref()
        .map_or(payload, |submission| submission.payload.as_slice());
    let timeout = deadline.saturating_duration_since(Instant::now());
    if timeout.is_zero() {
        return Ok(StateOutcome::Expired);
    }
    let reply = crate::resident_client::send_request_for_digest_detailed(
        &state.transport,
        &state.endpoint,
        &token,
        payload,
        timeout,
        &identity,
    );
    if let Some(submission) = &submission {
        match reply {
            Ok(reply) => return submission.bind_reply(&reply).map(StateOutcome::Answered),
            Err(ref error) if !containment::is_retryable_live_request_error(error) => {
                // A missing reply cannot prove that the evidence or ACK was
                // not applied. Stop before rediscovery or restart.
                return Err("native_evidence_submission_uncertain".to_owned());
            }
            Err(_) => {}
        }
    }
    if reply
        .as_ref()
        .err()
        .is_some_and(|error| !containment::is_retryable_live_request_error(error))
        && evidence_route::may_record_post_tool(payload)
    {
        return Err("native_evidence_submission_uncertain".to_owned());
    }
    match reply {
        Ok(reply) if foreign_lookup => return Ok(StateOutcome::Answered(reply)),
        // A foreign resident that rejects this runtime's policy snapshot or
        // a request it predates never will admit it; replace it with a
        // resident of our runtime.
        Ok(response)
            if handoff::retire_foreign_resident_rejecting_request(
                scope,
                state,
                runtime_digest,
                &response,
                deadline,
            ) =>
        {
            note("client_state_foreign_rejected", 1);
            handoff_record::record(
                state_base,
                runtime_digest,
                &state.runtime_sha256,
                Retirement::Rejected,
            );
        }
        Ok(reply) if same_runtime => return Ok(StateOutcome::Answered(reply)),
        Ok(reply) => {
            return Ok(StateOutcome::Answered(fallback::reply(
                payload, reply, deadline,
            )))
        }
        Err(error) if containment::skip_failed_home_state_request(&error, same_runtime, state) => {
            note("client_state_request_skipped", 1);
        }
        Err(error) => {
            let code = if error.code.len() <= 96
                && !error.code.is_empty()
                && error
                    .code
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            {
                error.code.as_str()
            } else {
                "native_client_request_failed"
            };
            return Err(format!("native_resident_live_request_failed:{code}"));
        }
    }
    Ok(StateOutcome::Next)
}

/// A runtime advertising readiness can still be talking to a foreign live
/// resident. Send that peer only the legacy binding fields it understands.
#[cfg(any(unix, windows))]
fn foreign_publication_payload(payload: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    let Ok(mut envelope) = crate::strict_json_value(payload) else {
        return Ok(Cow::Borrowed(payload));
    };
    if envelope["operation"] != "policy_snapshot_push" {
        return Ok(Cow::Borrowed(payload));
    }
    let Some(binding) = envelope
        .get_mut("request")
        .and_then(|request| request.get_mut("direct_lane"))
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Ok(Cow::Borrowed(payload));
    };
    #[cfg(unix)]
    let changed = {
        let readiness = binding.remove("workspace_readiness_lease");
        let consumer = binding.remove("evidence_consumer");
        readiness.is_some() || consumer.is_some()
    };
    #[cfg(windows)]
    let changed = binding
        .remove("windows_workspace_readiness_lease")
        .is_some();
    if !changed {
        return Ok(Cow::Borrowed(payload));
    }
    serde_json::to_vec(&envelope)
        .map(Cow::Owned)
        .map_err(|_| "native_client_frame_invalid".to_owned())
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
    let mut last_failure = None;
    let mut result = client_request_with_deadline_inner(
        state_base,
        payload,
        overall_deadline,
        client_lease,
        &mut last_failure,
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
        );
    }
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
    if let Some(response) = observe(Phase::ClientDiscovery, || {
        try_live_or_restart(
            state_base,
            payload,
            overall_deadline,
            &digest,
            client_lease,
            last_failure,
        )
    })? {
        return Ok(response);
    }
    if requires_live_resident(payload) {
        // Nothing is serving, which is the answer. Stop before the startup
        // lock, the restart budget and the spawn below them.
        return Err("native_resident_not_serving".to_owned());
    }
    if Instant::now() >= overall_deadline {
        return Err("native_client_deadline_exceeded".to_owned());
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
                    if let Some(response) = try_live_or_restart(
                        state_base,
                        payload,
                        overall_deadline,
                        &digest,
                        client_lease,
                        last_failure,
                    )? {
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
    if let Some(response) = observe(Phase::ClientDiscovery, || {
        try_live_or_restart(
            state_base,
            payload,
            overall_deadline,
            &digest,
            client_lease,
            last_failure,
        )
    })? {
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
        start_wait::wait_for_response(&mut spawned, deadline, || {
            try_live_or_restart(
                state_base,
                payload,
                overall_deadline,
                &digest,
                client_lease,
                last_failure,
            )
        })
    });
    start_wait::finish_request(request_result, || {
        containment::abort_spawned_managed(
            &mut spawned,
            &scope,
            &digest,
            generation,
            &token,
            overall_deadline,
        )
    })
}

#[cfg(test)]
mod startup_limit_tests {
    use super::{client_request_with_deadline, lease, requires_live_resident, startup_limit};
    use std::time::{Duration, Instant};

    #[test]
    fn diagnostics_publication_handoffs_and_config_commands_require_a_live_resident() {
        assert!(requires_live_resident(
            br#"{"operation":"resident_health"}"#
        ));
        assert!(requires_live_resident(
            br#"{"operation":"guard_config_load"}"#
        ));
        assert!(requires_live_resident(
            br#"{"operation":"policy_effective"}"#
        ));
        assert!(requires_live_resident(br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"consumer":{"resident_generation":7}}}}"#));
        assert!(requires_live_resident(br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"consumer_candidates":{"attempted":"test"}}}}"#));
        assert!(requires_live_resident(br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"observe_only":true}}}"#));
        assert!(!requires_live_resident(br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"shutdown":false}}}"#));
        assert!(!requires_live_resident(
            br#"{"operation":"prompt_analyze"}"#
        ));
        assert!(!requires_live_resident(br"{}"));
        assert!(!requires_live_resident(br"not json"));
    }

    #[test]
    fn live_only_requests_do_not_prepare_a_replacement_resident() {
        let root = std::env::temp_dir().join(format!(
            "hol-guard-observe-{}-{}",
            std::process::id(),
            crate::unique_nanos::unique_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let client_lease = lease::acquire(&root).unwrap();
        let health = br#"{"operation":"resident_health"}"#.as_slice();
        let drain = br#"{"operation":"hook_direct_evidence_commit","request":{"batch":{"shutdown":true,"consumer":{"resident_generation":7}}}}"#.as_slice();
        let config = br#"{"operation":"guard_config_load"}"#.as_slice();
        let policy = br#"{"operation":"policy_effective"}"#.as_slice();
        let receipt =
            br#"{"operation":"swarm","request":{"query":{"input":{"action":"launch_receipt"}}}}"#
                .as_slice();
        let enrollment = br#"{"operation":"swarm","request":{"query":{"input":{"action":"enrollment_target"}}}}"#.as_slice();
        let sync = br#"{"operation":"swarm","request":{"query":{"input":{"action":"sync_network_work"}}}}"#.as_slice();
        assert!(!requires_live_resident(
            br#"{"operation":"swarm","request":{"query":{"input":{"action":"launch"}}}}"#
        ));
        for payload in [receipt, enrollment, sync] {
            let envelope = crate::strict_json_value(payload).unwrap();
            assert!(super::swarm_lookup(&envelope));
            assert!(!super::needs_same_live_runtime(&envelope));
            assert!(!super::handoff::requires_own_runtime(payload));
        }
        for payload in [health, drain, config, policy, receipt, enrollment, sync] {
            let result = client_request_with_deadline(
                &root,
                payload,
                Instant::now() + Duration::from_secs(4),
                &client_lease,
            );
            // A work request on this empty root reaches the verifier-key
            // check. These stop before the startup lock or restart budget.
            assert_eq!(result.unwrap_err(), "native_resident_not_serving");
        }
        drop(client_lease);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn daemon_lifecycle_startup_keeps_the_cold_start_budget() {
        assert_eq!(
            startup_limit(br#"{"operation":"daemon_lifecycle_decide"}"#),
            Duration::from_secs(30)
        );
        assert_eq!(
            startup_limit(br#"{"operation":"prompt_analyze","deadline_budget_ms":30000}"#),
            Duration::from_secs(9)
        );
        assert_eq!(startup_limit(br"{}"), Duration::from_secs(9));
    }

    #[cfg(unix)]
    #[test]
    fn foreign_policy_snapshot_receives_the_legacy_binding() {
        use super::foreign_publication_payload;

        let envelope = serde_json::json!({
            "operation": "policy_snapshot_push",
            "deadline_budget_ms": 500,
            "request": {
                "schema": "guard-policy-snapshot-push.v1",
                "snapshot": {"generation": 1, "policy_digest": "a".repeat(64)},
                "direct_lane": {
                    "workspaces": ["/example"],
                    "inputs": [],
                    "evidence_consumer": "a".repeat(32),
                    "workspace_readiness_lease": {"publication": "a".repeat(32), "device": 4, "inode": 2}
                }
            }
        });
        let payload = serde_json::to_vec(&envelope).unwrap();
        let legacy_payload = foreign_publication_payload(&payload).unwrap();
        let legacy: serde_json::Value = serde_json::from_slice(&legacy_payload).unwrap();
        let mut expected = envelope;
        let binding = expected["request"]["direct_lane"].as_object_mut().unwrap();
        binding.remove("workspace_readiness_lease");
        binding.remove("evidence_consumer");
        assert_eq!(legacy, expected);
        assert!(matches!(
            foreign_publication_payload(&legacy_payload).unwrap(),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_workspace_readiness_keeps_foreign_evidence_consumer() {
        let mut envelope = serde_json::json!({
            "operation": "policy_snapshot_push",
            "request": {"direct_lane": {
                "windows_workspace_readiness_lease": {"publication": "a".repeat(32)},
                "evidence_consumer": "b".repeat(32),
            }}
        });
        let payload = serde_json::to_vec(&envelope).unwrap();
        let legacy = super::foreign_publication_payload(&payload).unwrap();
        envelope["request"]["direct_lane"]
            .as_object_mut()
            .unwrap()
            .remove("windows_workspace_readiness_lease");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&legacy).unwrap(),
            envelope
        );
    }
}

#[cfg(test)]
#[path = "managed_resident_live_failure_tests.rs"]
mod tests;
