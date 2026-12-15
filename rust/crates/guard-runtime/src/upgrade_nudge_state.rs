//! Rate-limited upgrade nudge bookkeeping, owned by the runtime.
//!
//! The scan flow is a snapshot: a developer runs it, reads the findings and
//! closes the terminal. When that pass surfaces high-severity findings, the
//! honest next step is continuous watching rather than another manual pass —
//! so the CLI may offer one line pointing at the live Protection Graph.
//!
//! State lives in `upgrade-nudges.json` inside the Guard home, a file this
//! feature owns outright. It deliberately does not use the shared sync-state
//! store: the store is the Python store's own file, opening it never creates
//! it, and the scan-first developer this nudge serves most often has no
//! initialized store at all. Every decision and write happens here in Rust;
//! the Python layer forwards severity counts and renders what it is handed.
//!
//! The invariants the decision keeps:
//!
//! - at most one nudge per 24 hours across every surface;
//! - a clean scan is not a value moment and never consumes the day's slot;
//! - a hint that cannot be recorded is not shown — an unwritable home must
//!   never turn into one nudge per scan;
//! - a lifetime impression cap retires the nudge even without a dismissal;
//! - dismissal is permanent state, not a counter that resets.
//!
//! One accepted tradeoff: the read-decide-write sequence does not lock across
//! processes, so two scans started in the same second can both show the line.
//! The failure mode is one duplicate hint on one day, never corruption — the
//! file write itself is atomic.
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fs2::FileExt;
use guard_contracts::utc_timestamp_micros;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::encrypted_secret_store::atomic_write_bytes;

pub(crate) const COMMAND: &str = "upgrade-nudge-state";
pub(crate) const FEATURE: &str = "native-upgrade-nudge-state-v1";
const SCHEMA: &str = "upgrade-nudge-state.v1";
const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
const STATE_FILE_NAME: &str = "upgrade-nudges.json";
const LOCK_FILE_NAME: &str = "upgrade-nudges.lock";
/// The scan exit path cannot stall on a contended lock: a few hundred
/// milliseconds of patience, then the offer reads as silence for the day.
const LOCK_PATIENCE: Duration = Duration::from_millis(300);
const LOCK_POLL: Duration = Duration::from_millis(10);
/// One nudge per day across every surface, matching the product contract.
const RATE_LIMIT_MICROS: i64 = 24 * 3600 * 1_000_000;
/// A developer who never acts on thirty offers over the life of the install
/// is not going to act on the thirty-first; the nudge retires itself.
const LIFETIME_IMPRESSION_CAP: i64 = 30;
const INVALID: &str = "upgrade_nudge_state_request_invalid";
const UNAVAILABLE: &str = "upgrade_nudge_state_unavailable";

/// Attribution rides the portal's existing `utm_*` convention so the channel
/// is measurable end to end: which surface offered, and that it came from the
/// CLI rather than a docs page or an email.
const PROTECT_URL: &str = "https://hol.org/guard/protect?utm_source=hol-guard-cli&utm_medium=stderr-hint&utm_campaign=upgrade-nudge&utm_content=scan_result";
const SURFACE_SCAN_RESULT: &str = "scan_result";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    schema: String,
    guard_home: PathBuf,
    op: String,
    /// The caller's clock, already in the ISO form the row stores.
    now: String,
    /// `scan_result`: findings at each severity for the pass that just ran.
    #[serde(default)]
    critical: i64,
    #[serde(default)]
    high: i64,
}

pub(crate) fn is_command(command: &str) -> bool {
    command == COMMAND
}

pub(crate) fn run_command(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "upgrade_nudge_state_request_unreadable".to_owned())?;
    if bytes.len() as u64 > MAX_REQUEST_BYTES {
        return Err("upgrade_nudge_state_request_too_large".to_owned());
    }
    let request: Request = serde_json::from_slice(&bytes).map_err(|_| INVALID.to_owned())?;
    let response = match handle(&request) {
        Ok(result) => json!({"ok": true, "result": result}),
        Err(code) => json!({"ok": false, "error": code}),
    };
    serde_json::to_vec(&response)
        .map_err(|_| "upgrade_nudge_state_response_encode_failed".to_owned())
}

pub(crate) fn handle(request: &Request) -> Result<Value, String> {
    if request.schema != SCHEMA {
        return Err(INVALID.to_owned());
    }
    let now = utc_timestamp_micros(request.now.trim()).ok_or("invalid_current_time")?;
    match request.op.as_str() {
        "scan_result" => transact(&request.guard_home, || scan_result(request, now)),
        "dismiss" => transact(&request.guard_home, || dismiss(request)),
        "status" => status(request),
        _ => Err(INVALID.to_owned()),
    }
}

/// Serialize one read-modify-write against every other nudge process. The
/// accepted duplicate-hint tradeoff never covered lost writes: a dismissal
/// overwritten by a concurrent scan save would re-nudge a developer who had
/// explicitly opted out, which is a worse violation than one duplicate line.
/// The lock is a small feature-owned file; contention beyond the patience
/// budget is silence, never a scan stall.
fn transact(
    guard_home: &Path,
    op: impl FnOnce() -> Result<Value, String>,
) -> Result<Value, String> {
    fs::create_dir_all(guard_home).map_err(|_| UNAVAILABLE.to_owned())?;
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(guard_home.join(LOCK_FILE_NAME))
        .map_err(|_| UNAVAILABLE.to_owned())?;
    let deadline = Instant::now() + LOCK_PATIENCE;
    loop {
        match lock.try_lock_exclusive() {
            Ok(()) => break,
            Err(_) if Instant::now() < deadline => std::thread::sleep(LOCK_POLL),
            Err(_) => return Err(UNAVAILABLE.to_owned()),
        }
    }
    let result = op();
    let _ = FileExt::unlock(&lock);
    result
}

fn state_path(guard_home: &Path) -> PathBuf {
    guard_home.join(STATE_FILE_NAME)
}

/// The saved state as an object. A file that is missing, unreadable or not
/// an object starts over empty: a corrupted nudge ledger must never silence
/// the feature for the rest of the install, and it never blocks a scan.
fn load(guard_home: &Path) -> Map<String, Value> {
    fs::read_to_string(state_path(guard_home))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| match value {
            Value::Object(state) => Some(state),
            _ => None,
        })
        .unwrap_or_default()
}

fn save(guard_home: &Path, state: &Map<String, Value>) -> Result<(), String> {
    let value = Value::Object(state.clone());
    let bytes = serde_json::to_vec(&value).map_err(|_| UNAVAILABLE.to_owned())?;
    atomic_write_bytes(&state_path(guard_home), &bytes, 0o600).map_err(|_| UNAVAILABLE.to_owned())
}

fn truthy_flag(state: &Map<String, Value>, key: &str) -> bool {
    state.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn impressions(state: &Map<String, Value>) -> i64 {
    state
        .get("impressions")
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

fn shown_recently(state: &Map<String, Value>, now: i64) -> bool {
    let Some(last) = state.get("last_shown_at").and_then(Value::as_str) else {
        return false;
    };
    utc_timestamp_micros(last).is_some_and(|last| now.saturating_sub(last) < RATE_LIMIT_MICROS)
}

/// Build the one-line offer for a scan pass that surfaced high-severity
/// findings. The copy stays inside the runtime so every caller renders the
/// same sentence and the surface never drifts per-client.
fn scan_result_nudge(severe: i64) -> Value {
    let plural = if severe == 1 { "finding" } else { "findings" };
    json!({
        "surface": SURFACE_SCAN_RESULT,
        "url": PROTECT_URL,
        "text": format!(
            "{severe} high-severity {plural} in one pass. Guard Cloud watches every scan and \
             install continuously: {PROTECT_URL} (HOL_GUARD_NO_UPGRADE_NUDGES=1 silences these)"
        ),
    })
}

/// `scan_result`: decide, then record before answering. The rate-limit stamp
/// is only written when a nudge actually shows, so a suppressed or clean pass
/// never pushes the next genuine value moment past the 24-hour line — and a
/// stamp that cannot be written means the nudge is not shown at all, because
/// an unrecorded show is one nudge per scan forever.
fn scan_result(request: &Request, now: i64) -> Result<Value, String> {
    let mut state = load(&request.guard_home);
    if truthy_flag(&state, "dismissed") {
        return Ok(json!({"show": false, "reason": "dismissed"}));
    }
    if impressions(&state) >= LIFETIME_IMPRESSION_CAP {
        return Ok(json!({"show": false, "reason": "impression_cap"}));
    }
    if shown_recently(&state, now) {
        return Ok(json!({"show": false, "reason": "rate_limited"}));
    }
    let severe = request.critical.max(0).saturating_add(request.high.max(0));
    if severe == 0 {
        return Ok(json!({"show": false, "reason": "no_value_moment"}));
    }
    let nudge = scan_result_nudge(severe);
    state.insert(
        "last_shown_at".to_owned(),
        Value::from(request.now.as_str()),
    );
    state.insert(
        "impressions".to_owned(),
        Value::from(impressions(&state).saturating_add(1)),
    );
    state.insert("last_surface".to_owned(), Value::from(SURFACE_SCAN_RESULT));
    match save(&request.guard_home, &state) {
        Ok(()) => Ok(json!({"show": true, "reason": "shown", "nudge": nudge})),
        Err(_) => Ok(json!({"show": false, "reason": "state_unwritable"})),
    }
}

/// `dismiss`: a permanent opt-out. The env var covers the quick case; this
/// row is what an explicit `hol-guard` dismissal verb would write.
fn dismiss(request: &Request) -> Result<Value, String> {
    let mut state = load(&request.guard_home);
    state.insert("dismissed".to_owned(), Value::Bool(true));
    save(&request.guard_home, &state)?;
    Ok(json!({"dismissed": true}))
}

/// `status`: the state as stored, for diagnostics and tests.
fn status(request: &Request) -> Result<Value, String> {
    Ok(Value::Object(load(&request.guard_home)))
}

#[cfg(test)]
#[path = "upgrade_nudge_state_tests.rs"]
mod tests;
