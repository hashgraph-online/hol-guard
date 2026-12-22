//! `POST /v1/presence/devices/*`: pinning and revoking the devices whose
//! signatures prove a person is present (GSB-T122).
//!
//! Pinning and revoking pass the approval gate's settings check, as a
//! settings change does. Pinning a second device also needs an assertion
//! from a device already pinned, signed for the new key; the enrollment
//! challenge route hands out the challenge it answers. Device keys are
//! public halves only. Nothing here is reachable from a box, and none of it
//! reaches agent-visible text.
//!
//! Once the gate has run, a step that fails closes the connection rather
//! than hand the request on, which would run the gate a second time.

use serde_json::{json, Map, Value};

use super::super::records::now_isoformat;
use super::gate::{self, Gate};
use super::{NativeReads, ReadConfig};
use crate::guard_store_presence_ops::{ENROLL_CHALLENGE_METHOD, ENROLL_METHOD, REVOKE_METHOD};

pub(super) const ENROLL: &str = "/v1/presence/devices/enroll";
pub(super) const ENROLL_CHALLENGE: &str = "/v1/presence/devices/enroll/challenge";
pub(super) const REVOKE: &str = "/v1/presence/devices/revoke";

/// A base64url P-256 point is 87 characters; anything far longer is not one.
const KEY_BYTES: usize = 128;
const LABEL_BYTES: usize = 64;
const ID_BYTES: usize = 64;

/// The presence `POST` paths this module answers.
pub(super) fn writes(path: &str) -> bool {
    matches!(path, ENROLL | ENROLL_CHALLENGE | REVOKE)
}

/// `POST path` with its JSON body. `None` closes the connection.
pub(super) fn post(
    path: &str,
    payload: &Map<String, Value>,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value)> {
    if path == ENROLL_CHALLENGE {
        // A challenge is useless without a pinned device's signature.
        let Some(key) = field(payload, "public_key", KEY_BYTES) else {
            return Some(invalid());
        };
        let issued = reads
            .store_write(
                config,
                ENROLL_CHALLENGE_METHOD,
                json!({ "public_key": key }),
            )
            .ok()?;
        return Some((200, issued));
    }
    let args = if path == ENROLL {
        let (Some(key), Some(label)) = (
            field(payload, "public_key", KEY_BYTES),
            field(payload, "label", LABEL_BYTES),
        ) else {
            return Some(invalid());
        };
        json!({
            "public_key": key,
            "label": label,
            "presence": payload.get("presence").cloned().unwrap_or(Value::Null),
        })
    } else {
        let Some(device) = field(payload, "device_id", ID_BYTES) else {
            return Some(invalid());
        };
        json!({ "device_id": device })
    };
    if let Some(refused) = settings_gate(payload, config) {
        return Some(refused);
    }
    let mut args = args;
    args["now"] = Value::String(now_isoformat()?);
    let method = if path == ENROLL {
        ENROLL_METHOD
    } else {
        REVOKE_METHOD
    };
    let reply = reads.store_write(config, method, args).ok()?;
    let status = match reply.get("error").and_then(Value::as_str) {
        None => 200,
        Some(_) => 403,
    };
    Some((status, reply))
}

/// `require_high_risk(purpose="settings_write")`, then
/// `require_settings_write` with its grant. `None` lets the request through.
fn settings_gate(payload: &Map<String, Value>, config: &ReadConfig) -> Option<(u16, Value)> {
    let grant = match gate::require_high_risk("settings_write", payload, config)
        .unwrap_or_else(gate::unavailable)
    {
        Gate::Passed(grant) => grant,
        Gate::Refused(status, body) => return Some((status, Value::Object(body))),
    };
    match gate::require_settings_write(grant, config).unwrap_or_else(gate::unavailable) {
        Gate::Passed(_) => None,
        Gate::Refused(status, body) => Some((status, Value::Object(body))),
    }
}

fn field<'a>(payload: &'a Map<String, Value>, key: &str, limit: usize) -> Option<&'a str> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= limit)
}

fn invalid() -> (u16, Value) {
    (400, json!({ "error": "presence_request_invalid" }))
}

#[cfg(test)]
#[path = "daemon_edge_presence_tests.rs"]
mod tests;
