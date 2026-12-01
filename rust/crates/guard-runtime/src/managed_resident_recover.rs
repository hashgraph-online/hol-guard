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

use std::path::Path;
use std::time::{Duration, Instant};

use guard_contracts::{
    ResidentHealthResultV1, RESIDENT_HEALTH_REQUEST_SCHEMA, RESIDENT_HEALTH_RESULT_SCHEMA,
};
use serde::Serialize;

use crate::resident_state::{discover_home_states_prefer, runtime_digest, token_from_state};

const HEALTH_TIMEOUT: Duration = Duration::from_secs(2);
/// The resident drains its workers for up to two seconds after it accepts the
/// stop, and a stuck worker uses all of it; this leaves room for that drain and
/// for the stop to be confirmed afterwards.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// The resident that answered, by process id and start marker, so a stop
/// reaches only that process and never a replacement started since.
type Answered = (ResidentHealthResultV1, u32, String);

/// What `resident-recover` found and did.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Recovery {
    /// `absent` when no resident is serving, `unanswered` when one is
    /// published but did not answer its health operation, `serving` when it
    /// answered with no stuck worker, and `stuck` when it answered with one.
    pub state: &'static str,
    /// Evaluation workers the resident reported stuck.
    pub stuck_workers: u32,
    /// Evaluation workers it has.
    pub workers: u32,
    /// Whether this call stopped the resident.
    pub stopped: bool,
    /// Why a stuck resident could not be stopped, so repair can say so
    /// instead of reporting the daemon as fine.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_error: Option<String>,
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
            let Ok(token) = token_from_state(&state) else {
                continue;
            };
            let identity = crate::resident_client::ExpectedProcessIdentity {
                process_id: state.process_id,
                start_marker: &state.process_start_marker,
                runtime: crate::resident_client::ExpectedRuntime::Digest(&state.runtime_sha256),
            };
            let Ok(reply) = crate::resident_client::send_request_for_digest(
                &state.transport,
                &state.endpoint,
                &token,
                &health_request(),
                remaining,
                &identity,
            ) else {
                continue;
            };
            if let Some(health) = serde_json::from_slice::<ResidentHealthResultV1>(&reply)
                .ok()
                .filter(|health| health.schema == RESIDENT_HEALTH_RESULT_SCHEMA)
            {
                return Ok(Some((health, state.process_id, state.process_start_marker)));
            }
            refused |= crate::resident_protocol::is_retryable_refusal(&reply);
        }
        let pause = crate::resident_protocol::REFUSAL_RETRY_PAUSE;
        if !refused || deadline.saturating_duration_since(Instant::now()) <= pause {
            return Ok(None);
        }
        std::thread::sleep(pause);
    }
}

/// Read what the serving resident reports and, unless `dry_run`, stop it when
/// any evaluation worker is stuck.
pub(crate) fn recover_stuck(state_base: &Path, dry_run: bool) -> Result<Recovery, String> {
    let published = !discover_home_states_prefer(state_base, Some(&runtime_digest()?))?.is_empty();
    let Some((health, process_id, start_marker)) = ask_health(state_base)? else {
        return Ok(Recovery {
            state: if published { "unanswered" } else { "absent" },
            stuck_workers: 0,
            workers: 0,
            stopped: false,
            stop_error: None,
        });
    };
    let stuck_workers = health.evaluation.stuck;
    let workers = health.evaluation.workers;
    if stuck_workers == 0 {
        return Ok(Recovery {
            state: "serving",
            stuck_workers,
            workers,
            stopped: false,
            stop_error: None,
        });
    }
    let stop_error = if dry_run {
        None
    } else {
        crate::managed_resident::stop_managed_generation(
            state_base,
            false,
            Some((process_id, &start_marker)),
            STOP_TIMEOUT,
        )
        .err()
    };
    Ok(Recovery {
        state: "stuck",
        stuck_workers,
        workers,
        stopped: !dry_run && stop_error.is_none(),
        stop_error,
    })
}
