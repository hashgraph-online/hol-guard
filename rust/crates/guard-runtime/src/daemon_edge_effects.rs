//! `POST /v1/effects/reviews/decision` and `/v1/effects/decisions/remove`:
//! the answers to held-effect reviews (GSB-T111 to T113), answered by the
//! edge. `POST /v1/effects/reviews/challenge` opens the presence challenge
//! a held review's answer must carry signed (GSB-T122, T123); a refused
//! assertion is a 403 and saves nothing.
//!
//! Both pass the approval gate's high-risk check first, the same proof of
//! presence a queued review's answer needs, on a path no box reaches. The
//! store saves and signs the answer; only then, with no store lock or
//! storage gate held, does the edge replay the held effect a live session
//! still holds, and spend an Allow once answer that replay used.
//!
//! Once the gate has run, a step that fails closes the connection rather
//! than hand the request on, which would run the gate a second time.

use serde_json::{json, Map, Value};

use super::super::records::now_isoformat;
use super::gate::{self, Gate};
use super::{NativeReads, ReadConfig};
use crate::guard_store_effect_ops::{replay, ANSWER_METHOD, REMOVE_METHOD, SPEND_METHOD};
use crate::guard_store_effect_presence::CHALLENGE_METHOD;

pub(super) const ANSWER: &str = "/v1/effects/reviews/decision";
pub(super) const REMOVE: &str = "/v1/effects/decisions/remove";
pub(super) const CHALLENGE: &str = "/v1/effects/reviews/challenge";

const ALLOW_ONCE: &str = "allow-once";
const ALWAYS_ALLOW: &str = "always-allow";
/// Review and decision ids are short ASCII; anything longer is not one.
const ID_BYTES: usize = 128;

#[path = "daemon_edge_grants.rs"]
mod grants;

/// The effect `POST` paths this module answers.
pub(super) fn writes(path: &str) -> bool {
    matches!(path, ANSWER | REMOVE | CHALLENGE) || grants::writes(path)
}

/// `POST path` with its JSON body. `None` closes the connection.
pub(super) fn post(
    path: &str,
    payload: &Map<String, Value>,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value)> {
    if path == CHALLENGE {
        return challenge(payload, config, reads);
    }
    if grants::writes(path) {
        return grants::post(path, payload, config, reads);
    }
    let answering = path == ANSWER;
    let Some(id) = field(
        payload,
        if answering {
            "review_id"
        } else {
            "decision_id"
        },
    ) else {
        return Some(invalid());
    };
    let choice = match (answering, field(payload, "choice")) {
        (false, _) => None,
        (true, Some(choice @ (ALLOW_ONCE | ALWAYS_ALLOW))) => Some(choice),
        (true, _) => return Some(invalid()),
    };
    let purpose = if answering {
        "approval_decision"
    } else {
        "policy_clear"
    };
    match gate::require_high_risk(purpose, payload, config).unwrap_or_else(gate::unavailable) {
        Gate::Refused(status, refusal) => return Some((status, Value::Object(refusal))),
        Gate::Passed(_) => {}
    }
    let Some(choice) = choice else {
        let removed = reads
            .store_write(config, REMOVE_METHOD, json!({ "decision_id": id }))
            .ok()?;
        return Some((200, removed));
    };
    let now = now_isoformat()?;
    let answer = reads
        .store_write(
            config,
            ANSWER_METHOD,
            json!({
                "review_id": id,
                "choice": choice,
                "now": now,
                "presence": payload.get("presence").cloned().unwrap_or(Value::Null),
            }),
        )
        .ok()?;
    if let Some(code) = answer
        .get("error")
        .and_then(Value::as_str)
        .filter(|code| code.starts_with("presence_"))
    {
        return Some((403, json!({ "answered": false, "error": code })));
    }
    if answer.get("answered") != Some(&Value::Bool(true)) {
        return Some((
            409,
            json!({ "answered": false, "error": "effect_review_not_pending" }),
        ));
    }
    let review = answer.get("review")?;
    let released = replay(review);
    if released && choice == ALLOW_ONCE {
        // The replay was the one effect the answer named.
        let digest = review.get("effectDigest")?.clone();
        reads
            .store_write(config, SPEND_METHOD, json!({ "effect_digest": digest }))
            .ok()?;
    }
    Some((
        200,
        json!({ "answered": true, "released": released, "review": review }),
    ))
}

/// `POST /v1/effects/reviews/challenge`: a presence challenge for answering
/// one pending review with one choice. A challenge is useless without a
/// pinned device's signature, so issuing one needs no gate.
fn challenge(
    payload: &Map<String, Value>,
    config: &ReadConfig,
    reads: &NativeReads,
) -> Option<(u16, Value)> {
    let (Some(id), Some(choice @ (ALLOW_ONCE | ALWAYS_ALLOW))) =
        (field(payload, "review_id"), field(payload, "choice"))
    else {
        return Some(invalid());
    };
    let issued = reads
        .store_write(
            config,
            CHALLENGE_METHOD,
            json!({ "review_id": id, "choice": choice }),
        )
        .ok()?;
    let status = match issued.get("error").and_then(Value::as_str) {
        None => 200,
        Some("effect_review_not_pending") => 409,
        Some(_) => 403,
    };
    Some((status, issued))
}

fn field<'a>(payload: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    payload
        .get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= ID_BYTES && value.is_ascii())
}

fn invalid() -> (u16, Value) {
    (400, json!({ "error": "effect_request_invalid" }))
}

#[cfg(test)]
#[path = "daemon_edge_effects_tests.rs"]
mod tests;
