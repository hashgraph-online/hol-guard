//! Resident-owned accounting for policy-source fence windows.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, Read, Write};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::policy_bundle_time::micros_to_utc_isoformat;
use crate::resident_protocol::encode_response;

pub(crate) const HOOK_POLICY_FENCE_WINDOW_FEATURE: &str = "hook-policy-fence-window-v1";
pub(crate) const HOOK_REVIEW_FENCE_FEATURE: &str = "hook-review-fence-v1";
pub(crate) const POST_TOOL_REVIEW_REFRESH_FEATURE: &str = "hook-post-tool-review-refresh-v1";
pub(crate) const HOOK_POLICY_FENCE_WINDOW_WRITE_FEATURE: &str = "hook-policy-fence-window-write-v1";
pub(crate) const HOOK_POLICY_FENCE_WINDOW_WAIT_FEATURE: &str = "hook-policy-fence-window-wait-v1";
pub(crate) const REVIEW_REFRESH_COMMAND: &str = "hook-review-refresh";
pub(crate) const REVIEW_REFRESH_FEATURE: &str = "hook-review-refresh-v1";
pub(crate) const REVIEW_LEASE_COMMAND: &str = "hook-review-lease";
pub(crate) const REVIEW_LEASE_FEATURE: &str = "native-hook-review-lease-v1";
const REQUEST_SCHEMA: &str = "guard-hook-policy-fence-window-request.v1";
const RESULT_SCHEMA: &str = "guard-hook-policy-fence-window-result.v1";
const EVENT_NAME: &str = "policy_source_fence_window";
const OVERFLOW_EVENT_NAME: &str = "policy_source_fence_window_overflow";
const MAX_WAIT_MS: u64 = 8_000;
const POLL_MS: u64 = 100;
const DELIVERY_MARGIN_MS: u64 = 250;
const ATTEMPT_MARGIN_MS: u64 = 250;
const MAX_WINDOW_AGE_MICROS: i64 = 9_000_000;
const MAX_BATCH_EVENTS: usize = 16;
const MAX_PENDING_EVENTS: usize = 2 * MAX_BATCH_EVENTS;
const REVIEW_FENCE_MAX_WAIT_MS: u64 = 250;
const REVIEW_FENCE_POLL_MS: u64 = 2;
const POLICY_SOURCE_FENCE_ERROR: &str = "native_business_source_mutation_in_progress";
const SNAPSHOT_NOT_CURRENT_ERROR: &str = "native_policy_snapshot_not_current";
const CONTROL_BINDING_REFRESH_ERROR: &str = "native_command_control_authority_not_current";
const CONTROL_MUTATION_REFRESH_ERROR: &str = "native_command_control_mutation_in_progress";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HookPolicyFenceWindowRequestV1 {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    pub(crate) guard_home: String,
    pub(crate) action: String,
    #[serde(default)]
    pub(crate) admitted: Option<bool>,
    #[serde(default)]
    pub(crate) waited_ms: Option<u64>,
    #[serde(default)]
    pub(crate) attempt_until_micros: Option<i64>,
    #[serde(default)]
    pub(crate) elapsed_ms: Option<u64>,
    #[serde(default)]
    pub(crate) remaining_ms: Option<u64>,
    #[serde(default)]
    pub(crate) persist_events: bool,
    #[serde(default)]
    pub(crate) bound: bool,
    #[serde(default)]
    pub(crate) event_name: Option<String>,
    #[serde(default)]
    pub(crate) recording_only: bool,
    #[serde(default)]
    pub(crate) failure_code: Option<String>,
    #[serde(default)]
    pub(crate) refreshed_once: bool,
    #[serde(default)]
    pub(crate) publisher_enabled: bool,
    #[serde(default)]
    pub(crate) snapshot_present: bool,
    #[serde(default)]
    pub(crate) snapshot_enforcing: bool,
    #[serde(default)]
    pub(crate) generation: Option<i64>,
    #[serde(default)]
    pub(crate) fenced: Option<bool>,
    #[serde(default)]
    pub(crate) binding_before: Option<Value>,
    #[serde(default)]
    pub(crate) binding_after: Option<Value>,
}

#[derive(Serialize)]
struct FenceEvent {
    event_name: &'static str,
    payload: Value,
    occurred_at: String,
}

struct Waiter {
    started_micros: i64,
    attempt_until_micros: Option<i64>,
}

#[derive(Default)]
struct WindowState {
    started_micros: i64,
    waiters: HashMap<String, Waiter>,
    absorbed: u64,
    exhausted: u64,
    pending_events: VecDeque<FenceEvent>,
    dropped_events: usize,
}

struct ReviewLease {
    _file: File,
    expires_at: Instant,
}

static WINDOWS: OnceLock<Mutex<HashMap<String, WindowState>>> = OnceLock::new();
static REVIEW_LEASES: OnceLock<Mutex<HashMap<String, ReviewLease>>> = OnceLock::new();

fn review_lease(guard_home: &str, timeout_ms: u64) -> Result<Option<File>, String> {
    let state_base = Path::new(guard_home).join("native-runtime");
    let private_root = crate::resident_state::private_root_for_state_base(&state_base)?;
    let gate = crate::policy_store::open_mutation_lock(
        &private_root.join("extension-control-authority.gate"),
        &private_root,
    )?;
    let lock = crate::policy_store::open_mutation_lock(
        &private_root.join("extension-control-authority.lock"),
        &private_root,
    )?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.min(REVIEW_FENCE_MAX_WAIT_MS));
    loop {
        if fs2::FileExt::try_lock_exclusive(&gate).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(REVIEW_FENCE_POLL_MS));
    }
    loop {
        if fs2::FileExt::try_lock_shared(&lock).is_ok() {
            let _ = fs2::FileExt::unlock(&gate);
            return Ok(Some(lock));
        }
        if Instant::now() >= deadline {
            let _ = fs2::FileExt::unlock(&gate);
            return Ok(None);
        }
        thread::sleep(Duration::from_millis(REVIEW_FENCE_POLL_MS));
    }
}

/// Hold the same shared lease for a library using an earlier resident.
/// Closing the input pipe releases the lock even when its caller exits early.
pub(crate) fn run_review_lease(
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<(), String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        guard_home: String,
        wait_ms: u64,
    }

    const INVALID: &str = "native_hook_review_lease_request_invalid";
    const LIMIT: u64 = 32 * 1024;
    let mut frame = Vec::new();
    (&mut input)
        .take(LIMIT + 1)
        .read_until(b'\n', &mut frame)
        .map_err(|_| INVALID.to_owned())?;
    if frame.len() as u64 > LIMIT || frame.last() != Some(&b'\n') {
        return Err(INVALID.to_owned());
    }
    let request: Request = serde_json::from_slice(&frame).map_err(|_| INVALID.to_owned())?;
    let guard_home = Path::new(&request.guard_home);
    if !guard_home.is_absolute() {
        return Err(INVALID.to_owned());
    }
    #[cfg(windows)]
    let _directory =
        crate::resident_state::bind_windows_existing_directory(guard_home, guard_home)?;
    let Some(lease) = review_lease(&request.guard_home, request.wait_ms)? else {
        return Ok(());
    };
    verify_review_lease(&request.guard_home, &lease)?;
    output
        .write_all(b"held\n")
        .and_then(|()| output.flush())
        .map_err(|_| "native_hook_review_lease_answer_failed".to_owned())?;
    if input
        .read(&mut [0_u8; 1])
        .map_err(|_| "native_hook_review_lease_transport_lost".to_owned())?
        != 0
    {
        return Err(INVALID.to_owned());
    }
    verify_review_lease(&request.guard_home, &lease)
}

#[cfg(unix)]
fn verify_review_lease(guard_home: &str, lease: &File) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    const INVALID: &str = "native_hook_review_lease_replaced";
    let held = lease.metadata().map_err(|_| INVALID.to_owned())?;
    let path = Path::new(guard_home).join("extension-control-authority.lock");
    let reachable = std::fs::symlink_metadata(path).map_err(|_| INVALID.to_owned())?;
    if !reachable.is_file()
        || reachable.nlink() != 1
        || (reachable.dev(), reachable.ino()) != (held.dev(), held.ino())
    {
        return Err(INVALID.to_owned());
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_review_lease(_guard_home: &str, _lease: &File) -> Result<(), String> {
    Ok(())
}

fn now_micros() -> Result<i64, String> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "hook_policy_fence_window_clock_invalid".to_owned())?;
    i64::try_from(duration.as_micros())
        .map_err(|_| "hook_policy_fence_window_clock_invalid".to_owned())
}

fn timestamp(micros: i64) -> Result<String, String> {
    micros_to_utc_isoformat(micros, "+00:00")
        .ok_or_else(|| "hook_policy_fence_window_clock_invalid".to_owned())
}

fn event(
    started_micros: i64,
    ended_micros: i64,
    absorbed: u64,
    exhausted: u64,
) -> Result<FenceEvent, String> {
    let ended_at = timestamp(ended_micros)?;
    Ok(FenceEvent {
        event_name: EVENT_NAME,
        payload: json!({
            "started_at": timestamp(started_micros)?,
            "ended_at": ended_at,
            "absorbed_calls": absorbed,
            "exhausted_calls": exhausted,
        }),
        occurred_at: ended_at,
    })
}

/// Put the older batch back ahead of newer windows collected during its write.
fn restore_batch(pending: &mut VecDeque<FenceEvent>, batch: Vec<FenceEvent>) -> usize {
    for event in batch.into_iter().rev() {
        pending.push_front(event);
    }
    let dropped = pending.len().saturating_sub(MAX_PENDING_EVENTS);
    pending.truncate(MAX_PENDING_EVENTS);
    dropped
}

#[derive(Serialize)]
struct PollPlan {
    sleep_ms: u64,
    retry_by_ms: u64,
    attempt_budget_ms: u64,
}

fn plan_wait(elapsed_ms: u64, remaining_ms: u64) -> Option<PollPlan> {
    let attempt_budget_ms = remaining_ms.saturating_sub(DELIVERY_MARGIN_MS);
    let retry_by_ms = MAX_WAIT_MS
        .saturating_sub(elapsed_ms)
        .min(attempt_budget_ms.saturating_sub(ATTEMPT_MARGIN_MS));
    (retry_by_ms >= POLL_MS).then_some(PollPlan {
        sleep_ms: POLL_MS,
        retry_by_ms,
        attempt_budget_ms,
    })
}

fn register_attempt(request: &HookPolicyFenceWindowRequestV1, budget_ms: u64) {
    let (Some(windows), Ok(now)) = (WINDOWS.get(), now_micros()) else {
        return;
    };
    let Ok(mut windows) = windows.lock() else {
        return;
    };
    if let Some(waiter) = windows
        .get_mut(&request.guard_home)
        .and_then(|state| state.waiters.get_mut(&request.request_id))
    {
        let duration = i64::try_from(budget_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(1000);
        waiter
            .attempt_until_micros
            .get_or_insert(now.saturating_add(duration));
    }
}

pub(crate) fn evaluate(request: &HookPolicyFenceWindowRequestV1) -> Result<Vec<u8>, String> {
    if request.schema != REQUEST_SCHEMA
        || request.request_id.is_empty()
        || request.request_id.len() > 128
        || request.guard_home.is_empty()
        || request.guard_home.len() > 4096
        || !matches!(
            request.action.as_str(),
            "enter"
                | "leave"
                | "attempt"
                | "absorb_direct"
                | "wait"
                | "review_enter"
                | "review_leave"
                | "review_decide"
                | "review_post_tool_decide"
                | "review_bind"
        )
    {
        return Err("hook_policy_fence_window_payload_invalid".to_owned());
    }
    if request.action == "wait" {
        // Scheduling is independent of telemetry storage. In particular a
        // busy event log must not consume a worker or suppress a valid poll.
        let poll = plan_wait(
            request.elapsed_ms.unwrap_or(MAX_WAIT_MS),
            request.remaining_ms.unwrap_or(0),
        );
        if let Some(poll) = &poll {
            register_attempt(request, poll.attempt_budget_ms);
        }
        return encode_response(&json!({
            "schema": RESULT_SCHEMA,
            "result": {
                "request_id": request.request_id,
                "poll": poll,
            },
        }));
    }
    if matches!(
        request.action.as_str(),
        "review_decide" | "review_post_tool_decide"
    ) {
        return review::evaluate(request);
    }
    if request.action == "review_bind" {
        return review::evaluate_binding(request);
    }
    if request.action == "review_enter" {
        let eligible = request.bound
            && !request.recording_only
            && matches!(
                request.event_name.as_deref(),
                Some("PreToolUse" | "UserPromptSubmit")
            );
        if !eligible {
            return encode_response(&json!({
                "schema": RESULT_SCHEMA,
                "result": {"request_id": request.request_id, "fenced": false},
            }));
        }
        let timeout_ms = request.remaining_ms.unwrap_or(REVIEW_FENCE_MAX_WAIT_MS);
        let fenced = match review_lease(&request.guard_home, timeout_ms) {
            Ok(Some(file)) => {
                let leases = REVIEW_LEASES.get_or_init(|| Mutex::new(HashMap::new()));
                let mut leases = leases
                    .lock()
                    .map_err(|_| "hook_policy_fence_review_state_poisoned".to_owned())?;
                let request_id = request.request_id.clone();
                let expires_at = Instant::now() + Duration::from_millis(timeout_ms);
                leases.insert(
                    request_id.clone(),
                    ReviewLease {
                        _file: file,
                        expires_at,
                    },
                );
                thread::spawn(move || {
                    let remaining = expires_at.saturating_duration_since(Instant::now());
                    thread::sleep(remaining);
                    if let Some(leases) = REVIEW_LEASES.get() {
                        if let Ok(mut leases) = leases.lock() {
                            if leases
                                .get(&request_id)
                                .is_some_and(|lease| lease.expires_at <= Instant::now())
                            {
                                leases.remove(&request_id);
                            }
                        }
                    }
                });
                true
            }
            Ok(None) | Err(_) => false,
        };
        return encode_response(&json!({
            "schema": RESULT_SCHEMA,
            "result": {
                "request_id": request.request_id,
                "fenced": if fenced { Value::Bool(true) } else { Value::Null },
            },
        }));
    }
    if request.action == "review_leave" {
        let leases = REVIEW_LEASES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut leases = leases
            .lock()
            .map_err(|_| "hook_policy_fence_review_state_poisoned".to_owned())?;
        leases.remove(&request.request_id);
        return encode_response(&json!({
            "schema": RESULT_SCHEMA,
            "result": {"request_id": request.request_id, "released": true},
        }));
    }
    let now = now_micros()?;
    let window_state = WINDOWS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut windows = window_state
        .lock()
        .map_err(|_| "hook_policy_fence_window_state_poisoned".to_owned())?;
    let state = windows.entry(request.guard_home.clone()).or_default();
    if request.action == "attempt" {
        if let Some(waiter) = state.waiters.get_mut(&request.request_id) {
            waiter.attempt_until_micros = request.attempt_until_micros.filter(|until| *until > now);
        }
    }
    let mut live = HashMap::new();
    for (request_id, waiter) in state.waiters.drain() {
        if request.action == "leave" && request_id == request.request_id {
            live.insert(request_id, waiter);
            continue;
        }
        let expiry = waiter
            .attempt_until_micros
            .unwrap_or_else(|| waiter.started_micros.saturating_add(MAX_WINDOW_AGE_MICROS));
        if now > expiry {
            state.exhausted = state.exhausted.saturating_add(1);
        } else {
            live.insert(request_id, waiter);
        }
    }
    state.waiters = live;
    if state.waiters.is_empty() && state.started_micros != 0 && state.exhausted > 0 {
        let value = event(state.started_micros, now, state.absorbed, state.exhausted)?;
        state.pending_events.push_back(value);
        state.started_micros = 0;
        state.absorbed = 0;
        state.exhausted = 0;
    }
    match request.action.as_str() {
        "enter" => {
            if state.waiters.is_empty() {
                state.started_micros = now;
                state.absorbed = 0;
                state.exhausted = 0;
            }
            state.waiters.insert(
                request.request_id.clone(),
                Waiter {
                    started_micros: now,
                    attempt_until_micros: None,
                },
            );
        }
        "attempt" => {}
        "leave" => {
            if state.waiters.remove(&request.request_id).is_some() {
                if request.admitted == Some(true) {
                    state.absorbed = state.absorbed.saturating_add(1);
                } else {
                    state.exhausted = state.exhausted.saturating_add(1);
                }
                if state.waiters.is_empty() {
                    let value = event(state.started_micros, now, state.absorbed, state.exhausted)?;
                    state.started_micros = 0;
                    state.absorbed = 0;
                    state.exhausted = 0;
                    state.pending_events.push_back(value);
                }
            }
        }
        "absorb_direct" => {
            let waited = request.waited_ms.unwrap_or(0).min(MAX_WAIT_MS);
            if !state.waiters.is_empty() {
                state.absorbed = state.absorbed.saturating_add(1);
            } else {
                let waited_micros = i64::try_from(waited)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000);
                let started = now.saturating_sub(waited_micros);
                state.pending_events.push_back(event(started, now, 1, 0)?);
            }
        }
        _ => unreachable!(),
    }
    let count = state.pending_events.len().min(MAX_BATCH_EVENTS);
    let mut window_events: Vec<_> = state.pending_events.drain(..count).collect();
    let mut overflow = None;
    if request.persist_events && state.dropped_events != 0 {
        overflow = Some(FenceEvent {
            event_name: OVERFLOW_EVENT_NAME,
            payload: json!({"dropped_windows": state.dropped_events}),
            occurred_at: timestamp(now)?,
        });
    }
    let reported_drops = if overflow.is_some() {
        std::mem::take(&mut state.dropped_events)
    } else {
        0
    };
    drop(windows);
    if request.persist_events && (!window_events.is_empty() || overflow.is_some()) {
        if persistence::write(
            &request.guard_home,
            window_events.iter().chain(overflow.as_ref()),
        )
        .is_err()
        {
            if let Ok(mut windows) = window_state.lock() {
                let state = windows.entry(request.guard_home.clone()).or_default();
                // Retry these completed windows on the next call. The write
                // either committed the entire batch or left it untouched.
                let dropped = restore_batch(&mut state.pending_events, window_events);
                state.dropped_events = state
                    .dropped_events
                    .saturating_add(reported_drops)
                    .saturating_add(dropped);
            }
            return Err("hook_policy_fence_window_write_failed".to_owned());
        }
        window_events.clear();
    }
    encode_response(&json!({
        "schema": RESULT_SCHEMA,
        "result": {
            "request_id": request.request_id,
            "window_event": window_events.first(),
            "window_events": window_events,
        },
    }))
}

#[path = "hook_policy_fence_window_persistence.rs"]
mod persistence;

#[path = "hook_policy_fence_window_review.rs"]
mod review;
pub(crate) use review::run_refresh_command;

#[cfg(test)]
#[path = "hook_policy_fence_window_op_tests.rs"]
mod tests;
