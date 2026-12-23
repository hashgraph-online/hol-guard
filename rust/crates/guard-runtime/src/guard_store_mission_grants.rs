//! Mission grants (GSB-T124): a person at the machine pre-authorizes one
//! held class on one target for a few uses, before the effects happen.
//! "This session may publish this package once."
//!
//! A grant is a workflow capability. Its binding names the class as the
//! effect and the target digest as the resource, so the store's own checks
//! apply: the signature, the use count, the expiry and the revocation are
//! verified on every claim, and each claim is a ledger entry that names the
//! grant. A grant is issued only with a presence assertion a pinned device
//! signed for its exact class, target, use count and expiry, so a box or an
//! agent cannot mint one. The broker consumes a use only on an exact class
//! and target match, and only for a held crossing: a denied effect is never
//! released.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use guard_contracts::{
    EffectBindingV1, EffectClassId, EffectRegistry, EffectTier, MissionGrantV1,
    PresenceAssertionV1, PresencePurposeV1, Sha256Hex,
};
use rusqlite::{Connection, Transaction, TransactionBehavior};
use serde_json::{json, Map, Value};

use crate::guard_store_args::Args;
use crate::guard_store_db::{StoreError, StoreResult};
use crate::guard_store_presence as presence;
use crate::guard_store_wfcap_contract::{ALGORITHM, CLAIM_SCHEMA};
use crate::guard_store_wfcap_driver::{self as driver, DriveError};
use crate::guard_store_wfcap_frame::{canonical, sha256_hex};

pub(crate) const CHALLENGE_METHOD: &str = "challenge_mission_grant";
pub(crate) const ISSUE_METHOD: &str = "issue_mission_grant";
pub(crate) const LIST_METHOD: &str = "list_mission_grants";
pub(crate) const REVOKE_METHOD: &str = "revoke_mission_grant";

/// The policy, task, issuer and subject every grant carries. A capability
/// with another task is not a grant and is never consumed here.
const POLICY: &str = "hol-guard.mission-grant";
const TASK: &str = "hol-guard.mission";
const ISSUER: &str = "hol-guard.approval-center";
const SUBJECT: &str = "hol-guard.egress-broker";
const VERSION: &str = "1";
const REVOKED: &str = "mission_grant_revoked";

const INVALID: StoreError = StoreError::Invalid("mission_grant_invalid");
const CLOCK: &str = "presence_clock_unavailable";

fn unix_now() -> Option<i64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(elapsed.as_secs()).ok()
}

fn random_hex(bytes: usize) -> StoreResult<String> {
    let mut buffer = vec![0_u8; bytes];
    getrandom::fill(&mut buffer).map_err(|_| StoreError::Invalid("mission_grant_random"))?;
    Ok(hex::encode(buffer))
}

/// The capability binding of one class on one target. The digests a grant
/// does not bind carry a fixed marker, so every grant binding has the same
/// shape and two grants differ only in class and target.
pub(crate) fn binding(class: &EffectClassId, target: &Sha256Hex) -> Value {
    let unbound = sha256_hex(b"hol-guard.mission-grant.unbound");
    json!({
        "operation_id": POLICY,
        "resource_type": "effect-target",
        "resource_sha256": target.as_str(),
        "repository_sha256": unbound,
        "workspace_sha256": unbound,
        "executable_sha256": unbound,
        "launch_sha256": unbound,
        "policy_id": POLICY,
        "policy_version": VERSION,
        "effect_id": class.as_str(),
        "effect_version": VERSION,
        "decision_id": "mission-grant",
        "decision_version": VERSION,
        "rules": [{ "rule_id": "mission-grant", "rule_version": VERSION }],
    })
}

fn grant(args: &Args) -> StoreResult<MissionGrantV1> {
    let value = args.raw("grant").ok_or(INVALID)?;
    serde_json::from_value(value.clone()).map_err(|_| INVALID)
}

/// A grant keeps its bounds and names a class a person may release: a held
/// crossing. A denied class has no answer to give ahead of time, and an
/// unknown one is not a class.
pub(crate) fn grantable(grant: &MissionGrantV1, now: i64) -> Result<(), &'static str> {
    grant.check(now)?;
    if EffectRegistry::built_in().tier(grant.class.as_str()) != EffectTier::HeldCrossing {
        return Err("mission_grant_class_not_held");
    }
    Ok(())
}

fn refused(code: &str) -> Value {
    json!({ "issued": false, "error": code })
}

/// `challenge_mission_grant`: open the presence challenge a person signs to
/// issue one grant. The grant's bounds are checked first.
pub(crate) fn challenge(connection: &Connection, args: &Args) -> StoreResult<Value> {
    let grant = grant(args)?;
    let unix = unix_now().ok_or(StoreError::Invalid(CLOCK))?;
    if let Err(code) = grantable(&grant, unix) {
        return Ok(json!({ "challenge": null, "error": code }));
    }
    if !presence::has_device(connection)? {
        return Ok(json!({ "challenge": null, "error": "presence_device_missing" }));
    }
    let subject = grant.subject().map_err(|_| INVALID)?;
    let request_id = format!("mg-{}", random_hex(16)?);
    let challenge = presence::issue(
        connection,
        &request_id,
        PresencePurposeV1::MissionGrant,
        subject,
        unix,
    )?;
    Ok(json!({ "challenge": challenge, "grant": grant }))
}

/// `issue_mission_grant`: issue a grant whose assertion a pinned device
/// signed. The assertion is checked and its challenge spent first, in a
/// transaction of its own; a refusal issues nothing.
pub(crate) fn issue(connection: &Connection, guard_home: &str, args: &Args) -> StoreResult<Value> {
    let grant = grant(args)?;
    let request_id = args.str("request_id")?;
    let unix = unix_now().ok_or(StoreError::Invalid(CLOCK))?;
    if let Err(code) = grantable(&grant, unix) {
        return Ok(refused(code));
    }
    let Some(assertion) = args.raw("presence") else {
        return Ok(refused(presence::REQUIRED));
    };
    let Ok(assertion) = serde_json::from_value::<PresenceAssertionV1>(assertion.clone()) else {
        return Ok(refused("presence_assertion_invalid"));
    };
    let subject = grant.subject().map_err(|_| INVALID)?;
    let (Some(now), Some(expires_at)) =
        (driver::timestamp(unix), driver::timestamp(grant.expires_at))
    else {
        return Ok(refused(CLOCK));
    };
    let transaction = Transaction::new_unchecked(connection, TransactionBehavior::Immediate)?;
    let device = match presence::accept(
        &transaction,
        &assertion,
        request_id,
        PresencePurposeV1::MissionGrant,
        &subject,
        unix,
        &now,
    )? {
        Ok(device) => device,
        Err(code) => return Ok(refused(code)),
    };
    transaction.commit()?;
    let capability_id = format!("mg-{}", random_hex(16)?);
    let provenance = format!("presence:{request_id}");
    let claim = json!({
        "schema_version": CLAIM_SCHEMA,
        "algorithm": ALGORITHM,
        "capability_id": capability_id,
        "approval_provenance_id": provenance,
        "task_id": TASK,
        "nonce": random_hex(16)?,
        "issuer_id": ISSUER,
        "subject_id": SUBJECT,
        "binding": binding(&grant.class, &grant.target),
        "issued_at": now,
        "not_before": now,
        "expires_at": expires_at,
        "max_uses": grant.uses,
    });
    let mut arguments = Map::new();
    arguments.insert("claim_json".to_owned(), Value::from(canonical(&claim)));
    arguments.insert("approval_provenance_id".to_owned(), Value::from(provenance));
    match driver::run(connection, Path::new(guard_home), "issue", &now, arguments) {
        Ok(_) => Ok(json!({
            "issued": true,
            "grantId": capability_id,
            "deviceId": device,
            "grant": grant,
        })),
        // Issued: the grant is in the store and listed. Nothing releases on
        // it until the next load settles the control.
        Err(DriveError::Unfinalized(code)) => Ok(json!({
            "issued": true,
            "grantId": capability_id,
            "deviceId": device,
            "grant": grant,
            "warning": code,
        })),
        Err(DriveError::Refused(code)) => Ok(refused(&code)),
        Err(DriveError::Unavailable(code)) => Ok(refused(code)),
    }
}

/// One stored grant row: its id, its signed claim and its use state.
struct Row {
    id: String,
    claim: Value,
    used: i64,
    revoked: bool,
}

/// Every stored grant. A home with no capability table has none.
fn rows(connection: &Connection) -> StoreResult<Vec<Row>> {
    let Ok(mut statement) = connection.prepare(
        "select capability_id, signed_claim_json, used_count, revoked_at \
         from guard_workflow_capabilities order by issued_at",
    ) else {
        return Ok(Vec::new());
    };
    let found = statement.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, Option<String>>(3)?,
        ))
    })?;
    let mut grants = Vec::new();
    for item in found {
        let (id, encoded, used, revoked) = item?;
        let Ok(signed) = serde_json::from_str::<Value>(&encoded) else {
            continue;
        };
        let claim = signed["claim"].clone();
        if claim["task_id"] == TASK && claim["subject_id"] == SUBJECT {
            grants.push(Row {
                id,
                claim,
                used,
                revoked: revoked.is_some(),
            });
        }
    }
    Ok(grants)
}

/// `list_mission_grants`: every grant, for the approval center.
pub(crate) fn list(connection: &Connection) -> StoreResult<Value> {
    let grants: Vec<Value> = rows(connection)?
        .into_iter()
        .map(|row| {
            json!({
                "grantId": row.id,
                "class": row.claim["binding"]["effect_id"],
                "target": row.claim["binding"]["resource_sha256"],
                "uses": row.claim["max_uses"],
                "used": row.used,
                "expiresAt": row.claim["expires_at"],
                "revoked": row.revoked,
            })
        })
        .collect();
    Ok(json!({ "grants": grants }))
}

/// `revoke_mission_grant`: revoke one grant. Its unused uses never release
/// anything after this.
pub(crate) fn revoke(connection: &Connection, guard_home: &str, args: &Args) -> StoreResult<Value> {
    let id = args.str("grant_id")?;
    if !rows(connection)?.iter().any(|row| row.id == id) {
        return Ok(json!({ "revoked": false, "error": "mission_grant_not_found" }));
    }
    let unix = unix_now().ok_or(StoreError::Invalid(CLOCK))?;
    let now = driver::timestamp(unix).ok_or(StoreError::Invalid(CLOCK))?;
    let mut arguments = Map::new();
    arguments.insert("capability_id".to_owned(), Value::from(id));
    arguments.insert("reason_code".to_owned(), Value::from(REVOKED));
    arguments.insert(
        "revocation_id".to_owned(),
        Value::from(format!("wcv-{}", random_hex(16)?)),
    );
    Ok(
        match driver::run(connection, Path::new(guard_home), "revoke", &now, arguments) {
            Ok(_) => json!({ "revoked": true }),
            Err(DriveError::Unfinalized(code)) => json!({ "revoked": true, "warning": code }),
            Err(DriveError::Refused(code)) => json!({ "revoked": false, "error": code }),
            Err(DriveError::Unavailable(code)) => json!({ "revoked": false, "error": code }),
        },
    )
}

/// Claim one use of a grant for `effect`: the id of the grant it used, or
/// `None` when no live grant names this exact class and target. The store
/// checks the signature, the window, the revocation and the use count
/// again, and records the claim with an invocation id unique to this use.
/// `connection` must have no transaction open.
pub(crate) fn consume(
    connection: &Connection,
    guard_home: &Path,
    effect: &EffectBindingV1,
) -> Option<String> {
    if effect.class.is_unknown() {
        return None;
    }
    let expected = binding(&effect.class, &effect.key);
    let now = driver::timestamp(unix_now()?)?;
    for row in rows(connection).ok()? {
        if row.revoked || row.claim["binding"] != expected {
            continue;
        }
        if row.used >= row.claim["max_uses"].as_i64().unwrap_or(0) {
            continue;
        }
        let provenance = row.claim["approval_provenance_id"].as_str()?.to_owned();
        let mut arguments = Map::new();
        arguments.insert("capability_id".to_owned(), Value::from(row.id.clone()));
        arguments.insert(
            "invocation_id".to_owned(),
            Value::from(format!(
                "effect:{}:{}",
                effect.digest.as_str(),
                random_hex(8).ok()?
            )),
        );
        arguments.insert("expected_binding".to_owned(), expected.clone());
        arguments.insert("expected_subject_id".to_owned(), Value::from(SUBJECT));
        arguments.insert("expected_task_id".to_owned(), Value::from(TASK));
        arguments.insert("expected_issuer_id".to_owned(), Value::from(ISSUER));
        arguments.insert(
            "expected_approval_provenance_id".to_owned(),
            Value::from(provenance),
        );
        arguments.insert(
            "receipt_id".to_owned(),
            Value::from(format!("wcr-{}", random_hex(16).ok()?)),
        );
        match driver::run(connection, guard_home, "claim", &now, arguments) {
            Ok(_) => return Some(row.id),
            // The use is spent, but the effect stays held until the control
            // settles; no other grant is tried for it.
            Err(DriveError::Unfinalized(_)) => return None,
            Err(_) => {}
        }
    }
    None
}

#[cfg(test)]
#[path = "guard_store_mission_grants_tests.rs"]
mod tests;
