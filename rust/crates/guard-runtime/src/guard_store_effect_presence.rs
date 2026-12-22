//! Proof of presence on held-effect answers (GSB-T122, GSB-T123).
//!
//! A review whose tier is a held crossing or above is answered only with an
//! assertion a pinned device signed for that review, that choice and that
//! effect: Allow once binds the effect digest, Always allow the effect key.
//! The approval center asks the resident for a challenge, the person
//! confirms on the device, and the answer carries the signed assertion back.
//! The assertion is checked, and its challenge spent, in the same
//! transaction that saves the answer, so a refusal saves nothing and an
//! assertion works once.
//!
//! Every route that answers a held review reaches the store through
//! `answer_effect_review`, so none of them can release a held class without
//! the assertion. No part of a challenge or an assertion is shown to an
//! agent.

use std::time::{SystemTime, UNIX_EPOCH};

use guard_contracts::{
    answer_subject, EffectBindingV1, EffectChoiceV1, EffectReviewV1, PresenceAssertionV1,
    PresencePurposeV1,
};
use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_effect_reviews as reviews;
use crate::guard_store_presence as presence;

pub(crate) const CHALLENGE_METHOD: &str = "challenge_effect_review";

const INVALID: StoreError = StoreError::Invalid("effect_review_invalid");
const ASSERTION: &str = "presence_assertion_invalid";
const CLOCK: &str = "presence_clock_unavailable";

/// The choice an answer or a challenge names.
pub(crate) fn choice(args: &Args) -> StoreResult<EffectChoiceV1> {
    serde_json::from_value(Value::String(args.str("choice")?.to_owned())).map_err(|_| INVALID)
}

fn binding(review: &EffectReviewV1) -> EffectBindingV1 {
    EffectBindingV1 {
        class: review.effect_class.clone(),
        key: review.effect_key.clone(),
        digest: review.effect_digest.clone(),
    }
}

fn unix_now() -> Option<i64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(elapsed.as_secs()).ok()
}

/// Whether answering `review` with `choice` may go ahead: always for a
/// review that needs no presence, and otherwise only when `args` carries an
/// assertion a pinned device signed for it. Accepting the assertion spends
/// its challenge on `connection`, inside the caller's transaction.
pub(crate) fn check(
    connection: &Connection,
    args: &Args,
    review: &EffectReviewV1,
    choice: EffectChoiceV1,
    now: &str,
) -> StoreResult<Result<(), &'static str>> {
    if !review.presence_required {
        return Ok(Ok(()));
    }
    let Some(assertion) = args.raw("presence").filter(|value| !value.is_null()) else {
        return Ok(Err(presence::REQUIRED));
    };
    let Ok(assertion) = serde_json::from_value::<PresenceAssertionV1>(assertion.clone()) else {
        return Ok(Err(ASSERTION));
    };
    let Ok(subject) = answer_subject(choice, &binding(review)) else {
        return Ok(Err(ASSERTION));
    };
    let Some(unix) = unix_now() else {
        return Ok(Err(CLOCK));
    };
    Ok(presence::accept(
        connection,
        &assertion,
        &review.review_id,
        PresencePurposeV1::EffectAnswer,
        &subject,
        unix,
        now,
    )?
    .map(|_| ()))
}

/// `challenge_effect_review`: open a presence challenge for answering one
/// pending review with one choice. A review that needs no presence gets no
/// challenge.
pub(crate) fn challenge(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let id = args.str("review_id")?;
    let choice = choice(args)?;
    let Some(review) = reviews::open(connection, id)? else {
        return Ok(json!({ "challenge": null, "error": "effect_review_not_pending" }));
    };
    if !review.presence_required {
        return Ok(json!({ "challenge": null, "presenceRequired": false }));
    }
    if !presence::has_device(connection)? {
        return Ok(json!({ "challenge": null, "error": "presence_device_missing" }));
    }
    let subject = answer_subject(choice, &binding(&review)).map_err(|_| INVALID)?;
    let unix = unix_now().ok_or(StoreError::Invalid(CLOCK))?;
    let challenge = presence::issue(
        connection,
        id,
        PresencePurposeV1::EffectAnswer,
        subject,
        unix,
    )?;
    Ok(json!({
        "challenge": challenge,
        "presenceRequired": true,
        "review": review,
    }))
}

#[cfg(test)]
#[path = "guard_store_effect_presence_tests.rs"]
mod tests;
