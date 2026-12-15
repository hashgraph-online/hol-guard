//! Rate-limited upgrade nudge bookkeeping, owned by the runtime.
//!
//! The scan flow is a snapshot: a developer runs it, reads the findings and
//! closes the terminal. When that pass surfaces high-severity findings, the
//! honest next step is continuous watching rather than another manual pass —
//! so the CLI may offer one line pointing at the live Protection Graph.
//!
//! This module owns the whole decision and its bookkeeping in one SQLite
//! transaction, mirroring `auto_update_state`: the Python layer renders what
//! it is handed and never decides anything. The invariants the decision
//! keeps:
//!
//! - at most one nudge per 24 hours across every surface;
//! - a clean scan is not a value moment and never consumes the day's slot;
//! - a lifetime impression cap retires the nudge even without a dismissal;
//! - dismissal is permanent state, not a counter that resets.
use std::io::Read;
use std::path::PathBuf;

use guard_contracts::utc_timestamp_micros;
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::sync_state_ledger::{read_payload, write_payload, LedgerCodes, SyncStateLedger};

pub(crate) const COMMAND: &str = "upgrade-nudge-state";
pub(crate) const FEATURE: &str = "native-upgrade-nudge-state-v1";
const SCHEMA: &str = "upgrade-nudge-state.v1";
const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
const STATE_KEY: &str = "guard_upgrade_nudge_state";
/// One nudge per day across every surface, matching the product contract.
const RATE_LIMIT_MICROS: i64 = 24 * 3600 * 1_000_000;
/// A developer who never acts on thirty offers over the life of the install
/// is not going to act on the thirty-first; the nudge retires itself.
const LIFETIME_IMPRESSION_CAP: i64 = 30;
const INVALID: &str = "upgrade_nudge_state_request_invalid";
const UNAVAILABLE: &str = "upgrade_nudge_state_unavailable";
const BUSY: &str = "upgrade_nudge_state_busy";

const PROTECT_URL: &str = "https://hol.org/guard/protect";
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
    let ledger = SyncStateLedger::new(
        &request.guard_home,
        LedgerCodes {
            busy: BUSY,
            unavailable: UNAVAILABLE,
        },
    );
    match request.op.as_str() {
        "scan_result" => ledger.transact(|tx| scan_result(tx, request, now)),
        "dismiss" => ledger.transact(|tx| dismiss(tx, request)),
        "status" => ledger.transact(|tx| status(tx)),
        _ => Err(INVALID.to_owned()),
    }
}

fn load(conn: &Connection) -> Result<Map<String, Value>, String> {
    let raw = read_payload(conn, STATE_KEY).map_err(|()| UNAVAILABLE.to_owned())?;
    Ok(raw
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| match value {
            Value::Object(state) => Some(state),
            _ => None,
        })
        .unwrap_or_default())
}

fn save(conn: &Connection, state: Map<String, Value>, now: &str) -> Result<(), String> {
    write_payload(conn, STATE_KEY, &Value::Object(state), now).map_err(|()| UNAVAILABLE.to_owned())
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

/// `scan_result`: decide and record in one transaction. The rate-limit stamp
/// is only written when a nudge actually shows, so a suppressed or clean pass
/// never pushes the next genuine value moment past the 24-hour line.
fn scan_result(conn: &Connection, request: &Request, now: i64) -> Result<Value, String> {
    let mut state = load(conn)?;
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
    save(conn, state, &request.now)?;
    Ok(json!({"show": true, "reason": "shown", "nudge": nudge}))
}

/// `dismiss`: a permanent opt-out. The env var covers the quick case; this
/// row is what an explicit `hol-guard` dismissal verb would write.
fn dismiss(conn: &Connection, request: &Request) -> Result<Value, String> {
    let mut state = load(conn)?;
    state.insert("dismissed".to_owned(), Value::Bool(true));
    save(conn, state, &request.now)?;
    Ok(json!({"dismissed": true}))
}

/// `status`: the row as stored, for diagnostics and tests.
fn status(conn: &Connection) -> Result<Value, String> {
    Ok(Value::Object(load(conn)?))
}

#[cfg(test)]
#[path = "upgrade_nudge_state_tests.rs"]
mod tests;
