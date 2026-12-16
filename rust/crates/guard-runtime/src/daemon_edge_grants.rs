//! `POST /v1/effects/grants/*`: mission grants (GSB-T124), answered by the
//! edge.
//!
//! A grant names one held class, one target digest, a use count and an
//! expiry. The challenge route opens the presence challenge a pinned device
//! signs for those exact terms; it needs no gate, because a challenge is
//! useless without that signature. Issuing passes the approval gate's
//! high-risk check as answering a review does, and the store refuses a
//! missing or wrong assertion with a 403. Revoking passes the gate as
//! removing a saved answer does. `GET /v1/effects/grants` lists ids,
//! classes, target digests and use counts only. Nothing here is reachable
//! from a box.
//!
//! Once the gate has run, a step that fails closes the connection rather
//! than hand the request on, which would run the gate a second time.

use serde_json::{json, Map, Value};

use super::super::gate::{self, Gate};
use super::super::{NativeReads, ReadConfig};
use crate::guard_store_mission_grants::{CHALLENGE_METHOD, ISSUE_METHOD, REVOKE_METHOD};

pub(super) const CHALLENGE: &str = "/v1/effects/grants/challenge";
pub(super) const ISSUE: &str = "/v1/effects/grants/issue";
pub(super) const REVOKE: &str = "/v1/effects/grants/revoke";

/// Grant and request ids are short ASCII; anything longer is not one.
const ID_BYTES: usize = 128;

/// The grant `POST` paths this module answers.
pub(super) fn writes(path: &str) -> bool {
    matches!(path, CHALLENGE | ISSUE | REVOKE)
}

/// `POST path` with its JSON body. `None` closes the connection.
pub(super) fn post(
    path: &str,
    payload: &Map<String, Value>,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value)> {
    match path {
        CHALLENGE => {
            let Some(grant) = payload.get("grant").filter(|grant| grant.is_object()) else {
                return Some(invalid());
            };
            let issued = reads
                .store_write(config, CHALLENGE_METHOD, json!({ "grant": grant }))
                .ok()?;
            Some((status(&issued), issued))
        }
        ISSUE => {
            let (Some(grant), Some(request)) = (
                payload.get("grant").filter(|grant| grant.is_object()),
                field(payload, "request_id"),
            ) else {
                return Some(invalid());
            };
            if let Some(refused) = high_risk("approval_decision", payload, config) {
                return Some(refused);
            }
            let issued = reads
                .store_write(
                    config,
                    ISSUE_METHOD,
                    json!({
                        "grant": grant,
                        "request_id": request,
                        "presence": payload.get("presence").cloned().unwrap_or(Value::Null),
                    }),
                )
                .ok()?;
            Some((status(&issued), issued))
        }
        _ => {
            let Some(id) = field(payload, "grant_id") else {
                return Some(invalid());
            };
            if let Some(refused) = high_risk("policy_clear", payload, config) {
                return Some(refused);
            }
            let revoked = reads
                .store_write(config, REVOKE_METHOD, json!({ "grant_id": id }))
                .ok()?;
            Some((status(&revoked), revoked))
        }
    }
}

fn high_risk(
    purpose: &str,
    payload: &Map<String, Value>,
    config: &ReadConfig,
) -> Option<(u16, Value)> {
    match gate::require_high_risk(purpose, payload, config).unwrap_or_else(gate::unavailable) {
        Gate::Refused(status, refusal) => Some((status, Value::Object(refusal))),
        Gate::Passed(_) => None,
    }
}

/// A presence refusal is a 403; a grant the store would not take is a 409.
fn status(reply: &Value) -> u16 {
    match reply.get("error").and_then(Value::as_str) {
        None => 200,
        Some(code) if code.starts_with("presence_") => 403,
        Some(_) => 409,
    }
}

fn field<'a>(payload: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    payload
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= ID_BYTES && value.is_ascii())
}

fn invalid() -> (u16, Value) {
    (400, json!({ "error": "mission_grant_request_invalid" }))
}

#[cfg(test)]
#[path = "daemon_edge_grants_tests.rs"]
mod tests;
