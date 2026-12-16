//! The store methods that pin, list and revoke presence devices (GSB-T122).
//!
//! The first device is pinned behind the approval gate alone: before it,
//! nothing on the install can confirm presence. Every later device is pinned
//! only with an assertion from a device already pinned, signed for that new
//! key, so a stolen gate password alone cannot add a key. The assertion is
//! checked and its challenge spent in the transaction that pins the key.
//! The last unrevoked device cannot be revoked, and an install that ever
//! pinned one never returns to that first-device path.

use std::time::{SystemTime, UNIX_EPOCH};

use guard_contracts::{enroll_subject, PresenceAssertionV1, PresencePurposeV1};
use rusqlite::Connection;
use serde_json::{json, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_presence as presence;

pub(crate) const ENROLL_METHOD: &str = "presence_enroll_device";
pub(crate) const ENROLL_CHALLENGE_METHOD: &str = "presence_enroll_challenge";
pub(crate) const DEVICES_METHOD: &str = "presence_devices";
pub(crate) const REVOKE_METHOD: &str = "presence_revoke_device";

/// The request id an enrollment challenge names. One key is enrolled at a
/// time per challenge; the subject binds which.
const ENROLL_REQUEST: &str = "device-enroll";
const KEY: &str = "presence_device_key";
/// Every pinned device is revoked: trust is not reset by the gate alone.
const RECOVERY: &str = "presence_recovery_required";

fn unix_now() -> StoreResult<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .ok_or(StoreError::Invalid("presence_clock_unavailable"))
}

/// `presence_enroll_challenge`: the challenge an already pinned device signs
/// to approve pinning `public_key`. None is needed before the first device.
pub(crate) fn enroll_challenge(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let public_key = args.str("public_key")?;
    if !presence::ever_pinned(connection)? {
        return Ok(json!({ "challenge": null, "presenceRequired": false }));
    }
    if !presence::has_device(connection)? {
        return Ok(json!({ "challenge": null, "error": RECOVERY }));
    }
    let Ok(subject) = enroll_subject(public_key) else {
        return Ok(json!({ "challenge": null, "error": KEY }));
    };
    let challenge = presence::issue(
        connection,
        ENROLL_REQUEST,
        PresencePurposeV1::DeviceEnroll,
        subject,
        unix_now()?,
    )?;
    Ok(json!({ "challenge": challenge, "presenceRequired": true }))
}

/// `presence_enroll_device`: pin `public_key` under `label`. A refusal pins
/// nothing and spends nothing.
pub(crate) fn enroll(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let public_key = args.str("public_key")?;
    let label = args.str("label")?;
    let now = args.str("now")?;
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)?;
    if presence::ever_pinned(&transaction)? {
        if !presence::has_device(&transaction)? {
            return Ok(json!({ "enrolled": false, "error": RECOVERY }));
        }
        let Some(assertion) = args.raw("presence").filter(|value| !value.is_null()) else {
            return Ok(json!({ "enrolled": false, "error": presence::REQUIRED }));
        };
        let Ok(assertion) = serde_json::from_value::<PresenceAssertionV1>(assertion.clone()) else {
            return Ok(json!({ "enrolled": false, "error": "presence_assertion_invalid" }));
        };
        let Ok(subject) = enroll_subject(public_key) else {
            return Ok(json!({ "enrolled": false, "error": KEY }));
        };
        if let Err(code) = presence::accept(
            &transaction,
            &assertion,
            ENROLL_REQUEST,
            PresencePurposeV1::DeviceEnroll,
            &subject,
            unix_now()?,
            now,
        )? {
            return Ok(json!({ "enrolled": false, "error": code }));
        }
    }
    let device_id = match presence::enroll(&transaction, public_key, label, now) {
        Ok(device_id) => device_id,
        Err(StoreError::Invalid(code)) => return Ok(json!({ "enrolled": false, "error": code })),
        Err(error) => return Err(error),
    };
    transaction.commit()?;
    Ok(json!({ "enrolled": true, "deviceId": device_id }))
}

/// `presence_devices`: the pinned devices, without their keys.
pub(crate) fn devices(connection: &Connection) -> StoreResult<Value> {
    Ok(json!({ "devices": presence::devices(connection)? }))
}

/// `presence_revoke_device`: revoke one device.
pub(crate) fn revoke(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let device_id = args.str("device_id")?;
    let now = args.str("now")?;
    match presence::revoke(connection, device_id, now) {
        Ok(revoked) => Ok(json!({ "revoked": revoked })),
        Err(StoreError::Invalid(code)) if code == presence::LAST_DEVICE => {
            Ok(json!({ "revoked": false, "error": code }))
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
#[path = "guard_store_presence_ops_tests.rs"]
mod tests;
