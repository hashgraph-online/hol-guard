//! `resident-recover`: stop a serving resident whose evaluation workers are
//! stuck, so the next hook starts a fresh one.
//!
//! A worker blocked on something that never answers, such as a read that waits
//! forever, does not come back. Once every evaluation worker is held that way,
//! each hook runs out of time in the queue, yet the process is alive and
//! answers its health operation from the control lane. Nothing that only asks
//! whether the resident answers can tell it apart from a healthy one, so
//! `hol-guard repair` used to report it healthy and leave it in place.
//!
//! This asks the resident how many of its evaluation workers are stuck and,
//! when any are, stops it through the same authenticated route as
//! `resident-stop`. It never starts a resident: with none serving there is
//! nothing to recover, and asking must not be what brings one up.
//!
//! A resident can also stop answering altogether, for example when something
//! paused its process. It then holds the home's owner lock without serving, so
//! one that stays silent through several requests is ended instead of asked.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use guard_contracts::{
    ResidentHealthResultV1, RESIDENT_HEALTH_REQUEST_SCHEMA, RESIDENT_HEALTH_RESULT_SCHEMA,
};
use serde::Serialize;

use crate::resident_state::{
    discover_home_states_prefer, runtime_digest, token_from_state,
    validate_runtime_process_identity, ResidentState,
};

const HEALTH_TIMEOUT: Duration = Duration::from_secs(2);
/// The resident drains its workers for up to two seconds after it accepts the
/// stop, and a stuck worker uses all of it; this leaves room for that drain and
/// for the stop to be confirmed afterwards.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);
/// How long, and through how many requests, a running resident must stay
/// silent before it counts as unresponsive.
const SILENT_PATIENCE: Duration = Duration::from_secs(6);
const SILENT_ROUNDS: u32 = 3;
const SILENT_PAUSE: Duration = Duration::from_millis(250);
/// Client errors that mean the resident was not listening or said nothing.
const SILENT_CODES: [&str; 5] = [
    "native_client_connect_failed",
    "native_client_auth_nonce_failed",
    "native_client_deadline_exceeded",
    "native_client_frame_read_failed",
    "native_client_frame_write_failed",
];

/// The resident that answered, by process id and start marker, so a stop
/// reaches only that process and never a replacement started since.
type Answered = (ResidentHealthResultV1, u32, String);

/// What `resident-recover` found and did.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Recovery {
    /// `absent` when no resident is serving, `unanswered` when one is
    /// published but did not answer its health operation, `unresponsive` when
    /// it is running and stayed silent through repeated requests, `serving`
    /// when it answered with no stuck worker, and `stuck` when it answered
    /// with one.
    pub state: &'static str,
    /// Evaluation workers the resident reported stuck.
    pub stuck_workers: u32,
    /// Evaluation workers it has.
    pub workers: u32,
    /// Whether this call stopped the resident.
    pub stopped: bool,
    /// Why a resident could not be stopped, so repair can say so
    /// instead of reporting the daemon as fine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_error: Option<String>,
}

impl Recovery {
    /// A resident that was not touched.
    fn left(state: &'static str, stuck_workers: u32, workers: u32) -> Self {
        Self {
            state,
            stuck_workers,
            workers,
            stopped: false,
            stop_error: None,
        }
    }
}

fn health_request() -> Vec<u8> {
    let request_id = format!(
        "rr-{:x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos())
    );
    serde_json::to_vec(&serde_json::json!({
        "operation": "resident_health",
        "request": {"schema": RESIDENT_HEALTH_REQUEST_SCHEMA, "request_id": request_id},
    }))
    .unwrap_or_default()
}

/// What one health request to one published resident learned.
enum Probe {
    Health(Box<ResidentHealthResultV1>),
    /// It asked to be tried again, as a full queue does.
    Refused,
    /// It answered something else, or the request failed for a reason that
    /// says nothing about whether the process still runs.
    Inconclusive,
    /// It is not listening, or it took the request and said nothing.
    Silent,
}

fn probe(state: &ResidentState, timeout: Duration) -> Probe {
    let Ok(token) = token_from_state(state) else {
        return Probe::Inconclusive;
    };
    let identity = crate::resident_client::ExpectedProcessIdentity {
        process_id: state.process_id,
        start_marker: &state.process_start_marker,
        runtime: crate::resident_client::ExpectedRuntime::Digest(&state.runtime_sha256),
    };
    let reply = match crate::resident_client::send_request_for_digest(
        &state.transport,
        &state.endpoint,
        &token,
        &health_request(),
        timeout,
        &identity,
    ) {
        Ok(reply) => reply,
        Err(code) if SILENT_CODES.contains(&code.as_str()) => return Probe::Silent,
        Err(_) => return Probe::Inconclusive,
    };
    match serde_json::from_slice::<ResidentHealthResultV1>(&reply) {
        Ok(health) if health.schema == RESIDENT_HEALTH_RESULT_SCHEMA => {
            Probe::Health(Box::new(health))
        }
        _ if crate::resident_protocol::is_retryable_refusal(&reply) => Probe::Refused,
        _ => Probe::Inconclusive,
    }
}

/// The serving resident's own health, or `None` when none answered.
///
/// Discovery can return several published states, a retained one for this
/// runtime sorting ahead of a live resident of another, so each is asked in
/// turn until one answers or the shared deadline runs out. A resident that
/// refuses the probe as retryable, as a full queue does, is asked again
/// within the same deadline rather than recorded as not answering.
fn ask_health(state_base: &Path) -> Result<Option<Answered>, String> {
    let digest = runtime_digest()?;
    let deadline = Instant::now() + HEALTH_TIMEOUT;
    loop {
        let mut refused = false;
        for (_scope, _digest, state) in discover_home_states_prefer(state_base, Some(&digest))? {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            match probe(&state, remaining) {
                Probe::Health(health) => {
                    return Ok(Some((
                        *health,
                        state.process_id,
                        state.process_start_marker,
                    )));
                }
                Probe::Refused => refused = true,
                Probe::Inconclusive | Probe::Silent => {}
            }
        }
        let pause = crate::resident_protocol::REFUSAL_RETRY_PAUSE;
        if !refused || deadline.saturating_duration_since(Instant::now()) <= pause {
            return Ok(None);
        }
        std::thread::sleep(pause);
    }
}

type Published = (PathBuf, String, ResidentState);

/// Whether the published resident is still that same running process.
fn still_running(state: &ResidentState) -> bool {
    state.process_id != std::process::id()
        && validate_runtime_process_identity(
            state.process_id,
            &state.process_start_marker,
            &state.runtime_sha256,
        )
        .is_ok()
}

/// The published residents that are running but stayed silent through every
/// one of several requests. A machine too busy to answer once is not enough,
/// and any sign of life from one of them ends the search empty-handed.
fn silent_residents(state_base: &Path) -> Result<Vec<Published>, String> {
    let mut silent = discover_home_states_prefer(state_base, Some(&runtime_digest()?))?;
    silent.retain(|(_, _, state)| still_running(state));
    let deadline = Instant::now() + SILENT_PATIENCE;
    let mut rounds = 0;
    while !silent.is_empty() {
        let timeout = HEALTH_TIMEOUT / u32::try_from(silent.len()).unwrap_or(u32::MAX).min(4);
        for (_, _, state) in &silent {
            if !matches!(probe(state, timeout), Probe::Silent) && still_running(state) {
                return Ok(Vec::new());
            }
        }
        silent.retain(|(_, _, state)| still_running(state));
        rounds += 1;
        if rounds >= SILENT_ROUNDS && Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(SILENT_PAUSE);
    }
    Ok(silent)
}

/// What a caller wants done about a resident that is not working.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    /// Only report it.
    Report,
    /// Stop it when any evaluation worker is stuck or it is unresponsive.
    Repair,
    /// As `Repair`, but nobody asked: a resident that still has a free worker
    /// keeps serving, so it is left alone.
    Watch,
}

/// Read what the serving resident reports and, unless only reporting, stop it
/// when it can no longer do its work.
pub(crate) fn recover(state_base: &Path, action: Action) -> Result<Recovery, String> {
    let published = !discover_home_states_prefer(state_base, Some(&runtime_digest()?))?.is_empty();
    let Some((health, process_id, start_marker)) = ask_health(state_base)? else {
        if published {
            return recover_unresponsive(state_base, action);
        }
        return Ok(Recovery::left("absent", 0, 0));
    };
    let stuck_workers = health.evaluation.stuck;
    let workers = health.evaluation.workers;
    if stuck_workers == 0 {
        return Ok(Recovery::left("serving", stuck_workers, workers));
    }
    if action == Action::Report || (action == Action::Watch && stuck_workers < workers) {
        return Ok(Recovery::left("stuck", stuck_workers, workers));
    }
    let stop_error = crate::managed_resident::stop_managed_generation(
        state_base,
        false,
        Some((process_id, &start_marker)),
        STOP_TIMEOUT,
    )
    .err();
    Ok(Recovery {
        stopped: stop_error.is_none(),
        stop_error,
        ..Recovery::left("stuck", stuck_workers, workers)
    })
}

/// Nothing answered the first question. A frozen resident holds the home's
/// owner lock and cannot take the authenticated stop, so without this no
/// replacement could start until someone ended the process by hand.
fn recover_unresponsive(state_base: &Path, action: Action) -> Result<Recovery, String> {
    let silent = silent_residents(state_base)?;
    if silent.is_empty() {
        return Ok(Recovery::left("unanswered", 0, 0));
    }
    let left = Recovery::left("unresponsive", 0, 0);
    if action == Action::Report {
        return Ok(left);
    }
    let mut stop_error = None;
    for (scope, digest, state) in &silent {
        if let Err(error) =
            crate::managed_resident::end_unresponsive(state_base, scope, digest, state)
        {
            stop_error.get_or_insert(error);
        }
    }
    Ok(Recovery {
        stopped: stop_error.is_none(),
        stop_error,
        ..left
    })
}
