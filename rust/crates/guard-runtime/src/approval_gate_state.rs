#![forbid(unsafe_code)]
//! `approval_gate_state.py` — state helpers for the local approval-password
//! gate: `approval-gate.json` IO, lockout counters, ISO↔epoch conversion, and
//! the `optional_*` coercion helpers. State is a `serde_json::Value` object
//! (Python `dict[str, object]`).
//!
//! Time semantics: `epoch`/`iso_from_epoch`/`is_future` reuse
//! `guard_contracts::utc_timestamp` (`utc_timestamp_micros` /
//! `canonical_utc_timestamp`) so wire format (`...T...+00:00`, microsecond
//! precision) byte-matches Python's `datetime.isoformat()`.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

pub const APPROVAL_GATE_STATE_FILE: &str = "approval-gate.json";
pub const APPROVAL_GATE_MAX_COOLDOWN_SECONDS: u64 = 3600;
/// `(0, 900, 3600)` — the only cooldowns `unlock_cooldown` accepts.
pub const APPROVAL_GATE_ALLOWED_COOLDOWNS: [u64; 3] = [0, 900, APPROVAL_GATE_MAX_COOLDOWN_SECONDS];
pub const APPROVAL_GATE_LOCKOUT_FAILURES: i64 = 5;
pub const APPROVAL_GATE_LOCKOUT_SECONDS: i64 = 300;
pub const APPROVAL_GATE_COMBINED_LOCKOUT_FAILURES: i64 = 5;

/// `ApprovalGateFactor` literal — `password` | `totp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalGateFactor {
    Password,
    Totp,
}

impl ApprovalGateFactor {
    fn attempt_key(self) -> &'static str {
        match self {
            ApprovalGateFactor::Password => "password_failed_attempts",
            ApprovalGateFactor::Totp => "totp_failed_attempts",
        }
    }
}

/// `ApprovalGatePublicConfig` (`approval_gate_state.py:25-52`) — public gate
/// state safe for settings/dashboard responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalGatePublicConfig {
    pub enabled: bool,
    pub configured: bool,
    pub cooldown_seconds: i64,
    pub cooldown_active: bool,
    pub cooldown_expires_at: Option<String>,
    pub locked_until: Option<String>,
    pub fail_closed: bool,
    pub strict_all_decisions: bool,
    pub totp_enabled: bool,
    pub totp_pending: bool,
    pub totp_recent_satisfied: bool,
    pub pulse_enabled: bool,
    pub pulse_cooldown_seconds: i64,
    /// Whether the YID app shows the command of a single paused action.
    /// Off by default and always `false` while Pulse is off.
    pub pulse_show_command: bool,
}

impl ApprovalGatePublicConfig {
    /// `to_dict` — 14-key payload, insertion order preserved.
    pub fn to_dict(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "configured": self.configured,
            "cooldown_seconds": self.cooldown_seconds,
            "cooldown_active": self.cooldown_active,
            "cooldown_expires_at": self.cooldown_expires_at,
            "locked_until": self.locked_until,
            "fail_closed": self.fail_closed,
            "strict_all_decisions": self.strict_all_decisions,
            "totp_enabled": self.totp_enabled,
            "totp_pending": self.totp_pending,
            "totp_recent_satisfied": self.totp_recent_satisfied,
            "pulse_enabled": self.pulse_enabled,
            "pulse_cooldown_seconds": self.pulse_cooldown_seconds,
            "pulse_show_command": self.pulse_show_command,
        })
    }
}

fn state_path(guard_home: &Path) -> PathBuf {
    guard_home.join(APPROVAL_GATE_STATE_FILE)
}

/// `_load_state` (`approval_gate.py:1349-1366`) — absent file → `default_state()`;
/// unreadable/invalid JSON/non-object → `_fail_closed_state()`; else
/// `default_state()` merged with the payload and `cooldown_seconds` coerced to a
/// valid value (invalid → `0` rather than raising, per the try/except).
pub fn load_state(guard_home: &Path) -> Value {
    let path = state_path(guard_home);
    if !path.is_file() {
        return default_state();
    }
    let payload = fs::read_to_string(&path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok());
    let payload = match payload {
        Some(v) if v.is_object() => v,
        _ => return fail_closed_state(),
    };
    let mut state = default_state();
    // `state.update(payload)` — overlay keys.
    if let (Some(base), Some(over)) = (state.as_object_mut(), payload.as_object()) {
        for (k, v) in over {
            base.insert(k.clone(), v.clone());
        }
    }
    // `cooldown_seconds = _coerce_cooldown_seconds(...)` with except→0.
    let coerced = coerce_cooldown_seconds(state.get("cooldown_seconds")).unwrap_or(0);
    state
        .as_object_mut()
        .unwrap()
        .insert("cooldown_seconds".to_owned(), json!(coerced));
    state
}

/// `_fail_closed_state` (`approval_gate.py:1369-1372`) — default + forced on.
pub fn fail_closed_state() -> Value {
    let mut state = default_state();
    if let Some(o) = state.as_object_mut() {
        o.insert("enabled".to_owned(), json!(true));
        o.insert("fail_closed".to_owned(), json!(true));
    }
    state
}

/// `_coerce_cooldown_seconds` (`approval_gate.py:1377-1391`) — int/str→int,
/// not in `ALLOWED_COOLDOWNS` → `Err` (Python raises `ApprovalGateError`).
pub fn coerce_cooldown_seconds(value: Option<&Value>) -> Result<i64, String> {
    let seconds = match value {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                0
            } else {
                t.parse::<i64>().unwrap_or(0)
            }
        }
        _ => 0,
    };
    if APPROVAL_GATE_ALLOWED_COOLDOWNS.contains(&(seconds as u64)) {
        Ok(seconds)
    } else {
        Err("approval_gate_invalid_cooldown".to_owned())
    }
}

/// `default_state` (`approval_gate_state.py:67-77`).
pub fn default_state() -> Value {
    json!({
        "enabled": false,
        "cooldown_seconds": 0,
        "strict_all_decisions": false,
        "failed_attempts": 0,
        "password_failed_attempts": 0,
        "totp_failed_attempts": 0,
        "factor_generation": 0,
        "totp_enabled": false,
    })
}

/// Publish one complete snapshot. Each writer stages its own private file so
/// overlapping approvals cannot rename each other's pending state.
pub fn write_state(guard_home: &Path, state: &Value, now: Option<&str>) -> std::io::Result<()> {
    let mut payload = state.clone();
    if !payload.is_object() {
        payload = json!({});
    }
    let updated_at = match now {
        Some(n) => n.to_owned(),
        None => iso_from_epoch(now_epoch_seconds()),
    };
    payload
        .as_object_mut()
        .expect("object")
        .insert("updated_at".to_owned(), Value::String(updated_at));

    // `json.dumps(payload, indent=2, sort_keys=True)` — sort keys, 2-space indent.
    let body = serialization::json_dumps_sorted_indent2(&payload);
    crate::encrypted_secret_store::atomic_write_bytes(
        &state_path(guard_home),
        format!("{body}\n").as_bytes(),
        0o600,
    )
}

mod serialization;

fn now_epoch_seconds() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// `verifier` (`approval_gate_state.py:80-83`) — `state["verifier"]` if object.
pub fn verifier(state: &Value) -> Option<&Map<String, Value>> {
    state.get("verifier").and_then(|v| v.as_object())
}

/// `verify_password` (`approval_gate_state.py:85-96`) — PBKDF2-HMAC-SHA256,
/// **base64** salt + hash (NOT hex), `hmac.compare_digest`. `None`/malformed
/// verifier → `false`.
pub fn verify_password(password: &str, verifier_payload: Option<&Map<String, Value>>) -> bool {
    let verifier = match verifier_payload {
        Some(v) => v,
        None => return false,
    };
    let iterations = match optional_int(verifier.get("iterations")) {
        Some(i) if i > 0 => i as u32,
        _ => return false,
    };
    let (salt_b64, hash_b64) = match (
        verifier.get("salt").and_then(|v| v.as_str()),
        verifier.get("hash").and_then(|v| v.as_str()),
    ) {
        (Some(s), Some(h)) => (s, h),
        _ => return false,
    };
    let salt = match b64_std_decode(salt_b64) {
        Some(s) => s,
        None => return false,
    };
    let expected = match b64_std_decode(hash_b64) {
        Some(e) => e,
        None => return false,
    };
    if expected.is_empty() {
        return false;
    }
    let mut digest = vec![0u8; expected.len()];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, iterations, &mut digest);
    constant_time_eq(&digest, &expected)
}

/// `enabled` (`approval_gate_state.py:99-100`) — `enabled or fail_closed`.
pub fn enabled(state: &Value) -> bool {
    state.get("enabled").and_then(|v| v.as_bool()) == Some(true)
        || state.get("fail_closed").and_then(|v| v.as_bool()) == Some(true)
}

/// `record_failed_attempt` (`approval_gate_state.py:105-126`) — bump the
/// factor + combined counters; on reaching a lockout threshold set
/// `locked_until = now+300` and reset all counters. Persists via `write_state`.
pub fn record_failed_attempt(
    guard_home: &Path,
    state: &mut Value,
    factor: ApprovalGateFactor,
    now: Option<&str>,
) {
    let now_epoch = epoch(now);
    let factor_key = factor.attempt_key();
    let factor_attempts = optional_int(state.get(factor_key)).unwrap_or(0) + 1;
    let combined_attempts = optional_int(state.get("failed_attempts")).unwrap_or(0) + 1;
    let obj = state.as_object_mut().expect("state object");
    obj.insert(factor_key.to_owned(), json!(factor_attempts));
    obj.insert("failed_attempts".to_owned(), json!(combined_attempts));
    if factor_attempts >= APPROVAL_GATE_LOCKOUT_FAILURES
        || combined_attempts >= APPROVAL_GATE_COMBINED_LOCKOUT_FAILURES
    {
        obj.insert(
            "locked_until".to_owned(),
            json!(iso_from_epoch(
                now_epoch + APPROVAL_GATE_LOCKOUT_SECONDS as f64
            )),
        );
        obj.insert("failed_attempts".to_owned(), json!(0));
        obj.insert("password_failed_attempts".to_owned(), json!(0));
        obj.insert("totp_failed_attempts".to_owned(), json!(0));
    }
    let _ = write_state(guard_home, state, now);
}

/// `reset_failed_attempts` (`approval_gate_state.py:129-135`) — reset every
/// factor budget only after the required factor set succeeds.
pub fn reset_failed_attempts(state: &mut Value) {
    let obj = match state.as_object_mut() {
        Some(o) => o,
        None => return,
    };
    obj.insert("failed_attempts".to_owned(), json!(0));
    obj.insert("password_failed_attempts".to_owned(), json!(0));
    obj.insert("totp_failed_attempts".to_owned(), json!(0));
    obj.remove("locked_until");
}

/// `cooldown_active` (`approval_gate_state.py:138-139`).
pub fn cooldown_active(state: &Value, now_epoch: f64) -> bool {
    is_future(
        optional_string(state.get("cooldown_expires_at")).as_deref(),
        now_epoch,
    )
}

/// `is_future` (`approval_gate_state.py:142-145`) — `epoch(value) > now_epoch`.
pub fn is_future(value: Option<&str>, now_epoch: f64) -> bool {
    match value {
        None => false,
        Some(v) => epoch(Some(v)) > now_epoch,
    }
}

/// `epoch` (`approval_gate_state.py:148-155`) — `None` → `time.time()`;
/// `...Z` → `+00:00`; parse → unix seconds; `ValueError` → `0.0`.
///
/// `utc_timestamp_micros` returns `Option<i64>` micros; on parse failure we
/// return `0.0`, matching Python's `except ValueError: return 0.0`.
pub fn epoch(value: Option<&str>) -> f64 {
    match value {
        None => now_epoch_seconds(),
        Some(v) => {
            let normalized = if let Some(stripped) = v.strip_suffix('Z') {
                format!("{stripped}+00:00")
            } else {
                v.to_owned()
            };
            guard_contracts::utc_timestamp_micros(&normalized)
                .map(|m| m as f64 / 1_000_000.0)
                .unwrap_or(0.0)
        }
    }
}

/// `iso_from_epoch` (`approval_gate_state.py:158-159`) —
/// `datetime.fromtimestamp(v, utc).isoformat()`. Reuses the canonical emitter:
/// micros → `...T...+00:00`. Python emits `isoformat()` default timespec
/// (`auto`) which trims trailing microsecond zeros — but the stored values in
/// this module are whole-second epochs, so `.000000` collapses to omitted
/// fraction. To match Python exactly we use `canonical_utc_timestamp`, which
/// emits fixed `.ffffff`; Python's `isoformat()` on a whole-second timestamp
/// emits NO fraction. Divergence is only cosmetic (parse-equivalent), but for
/// byte parity we emit Python's `auto` form: fraction only when non-zero.
pub fn iso_from_epoch(value: f64) -> String {
    let micros = (value * 1_000_000.0).round() as i64;
    epoch_micros_to_iso(micros)
}

/// micros → `YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00` with `isoformat` `auto`
/// fraction (omitted when `us == 0`). Mirrors `canonical_utc_timestamp`'s math.
fn epoch_micros_to_iso(micros: i64) -> String {
    // Convert micros back through the contract parser's inverse by formatting
    // a seconds-precision value then re-canonicalizing is lossy; instead emit
    // directly using days/civil math via canonical on a probe string is not
    // available. Reuse guard_contracts' canonical path is seconds-in → we
    // instead emit from micros using the same civil algorithm.
    let days = micros.div_euclid(86_400_000_000);
    let within = micros.rem_euclid(86_400_000_000);
    let (year, month, day) = civil_from_days(days);
    let hour = (within / 3_600_000_000) as u32;
    let minute = ((within % 3_600_000_000) / 60_000_000) as u32;
    let second = ((within % 60_000_000) / 1_000_000) as u32;
    let us = (within % 1_000_000) as u32;
    if us == 0 {
        // Python isoformat(timespec='auto') omits an all-zero fraction.
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{us:06}+00:00")
    }
}

// Howard Hinnant civil-from-days (same algorithm as utc_timestamp.rs).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let day_of_era = z - era * 146097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_p = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_p + 2) / 5 + 1) as u32;
    let month = if month_p < 10 {
        month_p + 3
    } else {
        month_p - 9
    } as u32;
    let year = year + i64::from(month <= 2);
    (year, month, day)
}

/// `optional_string` (`approval_gate_state.py:162-165`) — non-empty str.
pub fn optional_string(value: Option<&Value>) -> Option<String> {
    match value.and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => Some(s.to_owned()),
        _ => None,
    }
}

/// `optional_bool` (`approval_gate_state.py:168-172`) — bool, else bool fallback.
pub fn optional_bool(value: Option<&Value>, fallback: Option<bool>) -> Option<bool> {
    if let Some(b) = value.and_then(|v| v.as_bool()) {
        return Some(b);
    }
    fallback
}

/// `optional_int` (`approval_gate_state.py:175-184`) — bool→int, int, or
/// numeric str (Python `int()`). Floats are NOT ints (Python `isinstance(x,int)`
/// is false for float).
pub fn optional_int(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Bool(b)) => Some(*b as i64),
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<i64>().ok()
            }
        }
        _ => None,
    }
}

/// `optional_float` (`approval_gate_state.py:187-196`) — bool→float, int/float,
/// or numeric str.
#[allow(dead_code)]
pub fn optional_float(value: Option<&Value>) -> Option<f64> {
    match value {
        Some(Value::Bool(b)) => Some(if *b { 1.0 } else { 0.0 }),
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<f64>().ok()
            }
        }
        _ => None,
    }
}

/// `prune_grants` (`approval_gate_state.py:202-208`) — in-place drop of grants
/// whose `expires_epoch <= now`. Operates on the `_ACTIVE_GRANTS` dict shape
/// (`{grant_id: {expires_epoch, ...}}`); the Rust grant table manages its own
/// pruning, so this is provided for parity with callers that pass a plain map.
#[allow(dead_code)]
pub fn prune_grants(grants: &mut Map<String, Value>, now_epoch: f64) {
    grants.retain(|_, metadata| {
        optional_float(metadata.get("expires_epoch")).unwrap_or(0.0) > now_epoch
    });
}

fn b64_std_decode(s: &str) -> Option<Vec<u8>> {
    use base64ct::{Base64, Encoding};
    Base64::decode_vec(s).ok()
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests;
