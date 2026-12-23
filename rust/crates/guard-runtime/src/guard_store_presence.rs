//! Presence devices and challenges, verified by the resident (GSB-T122).
//!
//! A device is a public key the resident pinned at enrollment: Guard Desktop's
//! key, whose platform access control requires biometrics or the secure
//! password prompt, or a paired device's. The private half never reaches the
//! resident, a box or an agent.
//!
//! A challenge is issued for one request, purpose and subject, and lives for
//! [`CHALLENGE_TTL_SECS`]. An assertion is accepted when a pinned, unrevoked
//! device signed it, it answers an unspent challenge that is still open, and
//! the caller's request, purpose and subject are the ones the challenge named.
//! Accepting it spends the challenge in the caller's transaction, so an old
//! assertion replayed later finds no open challenge.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use guard_contracts::{PresenceAssertionV1, PresenceChallengeV1, PresencePurposeV1, Sha256Hex};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::guard_store_db::{StoreError, StoreResult};

/// How long a challenge stays open for the person to answer.
pub(crate) const CHALLENGE_TTL_SECS: i64 = 300;
/// An uncompressed SEC1 P-256 point: `0x04 || x || y`.
const P256_POINT_BYTES: usize = 65;
/// DER ECDSA P-256 signatures are at most 72 bytes; base64url adds a third.
const MAX_SIGNATURE_TEXT: usize = 128;
const MAX_LABEL_BYTES: usize = 64;
/// Spent and expired challenges are kept this long, then dropped.
const CHALLENGE_RETENTION_SECS: i64 = 24 * 60 * 60;

pub(crate) const REQUIRED: &str = "presence_required";
const DEVICE: &str = "presence_device_unknown";
const SIGNATURE: &str = "presence_signature";
const CHALLENGE: &str = "presence_challenge_unknown";
const KEY: StoreError = StoreError::Invalid("presence_device_key");
const LABEL: StoreError = StoreError::Invalid("presence_device_label");

const SCHEMA: [&str; 2] = [
    "create table if not exists guard_presence_devices (
       device_id text primary key,
       public_key text not null unique,
       label text not null,
       enrolled_at text not null,
       revoked_at text
     ) strict",
    "create table if not exists guard_presence_challenges (
       nonce text primary key,
       request_id text not null,
       purpose text not null,
       subject text not null,
       expires_at integer not null,
       spent_at text
     ) strict",
];

pub(crate) fn ensure(connection: &Connection) -> StoreResult<()> {
    for statement in SCHEMA {
        connection.execute(statement, [])?;
    }
    Ok(())
}

/// Whether any device can answer a challenge on this install.
pub(crate) fn has_device(connection: &Connection) -> StoreResult<bool> {
    ensure(connection)?;
    Ok(connection
        .query_row(
            "select 1 from guard_presence_devices where revoked_at is null limit 1",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Whether any device was ever pinned here, revoked or not. Only an
/// install that never had one may pin its first behind the gate alone.
pub(crate) fn ever_pinned(connection: &Connection) -> StoreResult<bool> {
    ensure(connection)?;
    Ok(connection
        .query_row("select 1 from guard_presence_devices limit 1", [], |_| {
            Ok(())
        })
        .optional()?
        .is_some())
}

/// Pin a device's public key (base64url, uncompressed P-256 point). Returns
/// its device id. The caller has already proven the person is present.
pub(crate) fn enroll(
    connection: &Connection,
    public_key: &str,
    label: &str,
    now: &str,
) -> StoreResult<String> {
    ensure(connection)?;
    let key = URL_SAFE_NO_PAD.decode(public_key).map_err(|_| KEY)?;
    if key.len() != P256_POINT_BYTES || key[0] != 0x04 || !on_curve(&key) {
        return Err(KEY);
    }
    if label.is_empty() || label.len() > MAX_LABEL_BYTES || label.chars().any(|c| c.is_control()) {
        return Err(LABEL);
    }
    let device_id = device_id(&key);
    connection.execute(
        "insert into guard_presence_devices (device_id, public_key, label, enrolled_at) \
         values (?1, ?2, ?3, ?4) \
         on conflict(device_id) do update set label = excluded.label, \
         enrolled_at = excluded.enrolled_at, revoked_at = null",
        params![device_id, public_key, label, now],
    )?;
    Ok(device_id)
}

/// Whether `point` lies on P-256. A key exchange against a throwaway key
/// checks the point the way a peer's key is checked, so a point no device
/// could sign for is never pinned.
fn on_curve(point: &[u8]) -> bool {
    use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
    let Ok(own) = EphemeralPrivateKey::generate(&ECDH_P256, &ring::rand::SystemRandom::new())
    else {
        return false;
    };
    agree_ephemeral(own, &UnparsedPublicKey::new(&ECDH_P256, point), |_| ()).is_ok()
}

/// The pinned devices, newest first, without their keys. A read: an install
/// that never pinned one has no table yet.
pub(crate) fn devices(connection: &Connection) -> StoreResult<Vec<Value>> {
    let pinned: bool = connection.query_row(
        "select exists(select 1 from sqlite_master where type = 'table' \
         and name = 'guard_presence_devices')",
        [],
        |row| row.get(0),
    )?;
    if !pinned {
        return Ok(Vec::new());
    }
    let mut statement = connection.prepare(
        "select device_id, label, enrolled_at, revoked_at from guard_presence_devices \
         order by enrolled_at desc, device_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(json!({
            "deviceId": row.get::<_, String>(0)?,
            "label": row.get::<_, String>(1)?,
            "enrolledAt": row.get::<_, String>(2)?,
            "revokedAt": row.get::<_, Option<String>>(3)?,
        }))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Revoke a device. Its assertions are refused from now on.
pub(crate) fn revoke(connection: &Connection, device_id: &str, now: &str) -> StoreResult<bool> {
    ensure(connection)?;
    // The last unrevoked device stays: with none left, no answer could be
    // confirmed and no new device pinned. Pin its replacement first.
    let changed = connection.execute(
        "update guard_presence_devices set revoked_at = ?2 \
         where device_id = ?1 and revoked_at is null \
         and exists(select 1 from guard_presence_devices \
                    where revoked_at is null and device_id != ?1)",
        params![device_id, now],
    )?;
    if changed == 0 && is_last(connection, device_id)? {
        return Err(StoreError::Invalid(LAST_DEVICE));
    }
    Ok(changed == 1)
}

/// The refusal for revoking the one device that can still answer.
pub(crate) const LAST_DEVICE: &str = "presence_last_device";

fn is_last(connection: &Connection, device_id: &str) -> StoreResult<bool> {
    Ok(connection
        .query_row(
            "select 1 from guard_presence_devices where device_id = ?1 and revoked_at is null",
            [device_id],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Open a challenge for one request, purpose and subject at `now` (unix
/// seconds).
pub(crate) fn issue(
    connection: &Connection,
    request_id: &str,
    purpose: PresencePurposeV1,
    subject: Sha256Hex,
    now: i64,
) -> StoreResult<PresenceChallengeV1> {
    ensure(connection)?;
    connection.execute(
        "delete from guard_presence_challenges where expires_at < ?1",
        [now - CHALLENGE_RETENTION_SECS],
    )?;
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| StoreError::Invalid("presence_nonce"))?;
    let challenge = PresenceChallengeV1::new(
        request_id,
        purpose,
        subject,
        hex::encode(bytes),
        now + CHALLENGE_TTL_SECS,
    );
    connection.execute(
        "insert into guard_presence_challenges \
         (nonce, request_id, purpose, subject, expires_at) values (?1, ?2, ?3, ?4, ?5)",
        params![
            challenge.nonce,
            challenge.request_id,
            purpose_text(purpose),
            challenge.subject.as_str(),
            challenge.expires_at
        ],
    )?;
    Ok(challenge)
}

/// Check `assertion` against the challenge it answers and the subject the
/// caller is about to act on, and spend that challenge. `Ok(Err(code))` is
/// a refusal the caller reports; nothing is spent then.
pub(crate) fn accept(
    connection: &Connection,
    assertion: &PresenceAssertionV1,
    request_id: &str,
    purpose: PresencePurposeV1,
    subject: &Sha256Hex,
    now: i64,
    spent_at: &str,
) -> StoreResult<Result<String, &'static str>> {
    ensure(connection)?;
    let open = connection
        .query_row(
            "select request_id, purpose, subject, expires_at from guard_presence_challenges \
             where nonce = ?1 and spent_at is null",
            [&assertion.nonce],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((stored_request, stored_purpose, stored_subject, expires_at)) = open else {
        return Ok(Err(CHALLENGE));
    };
    let Ok(stored_subject) = Sha256Hex::try_from(stored_subject) else {
        return Ok(Err(CHALLENGE));
    };
    if stored_request != request_id
        || stored_purpose != purpose_text(purpose)
        || &stored_subject != subject
    {
        return Ok(Err("presence_mismatch"));
    }
    let challenge = PresenceChallengeV1::new(
        request_id,
        purpose,
        stored_subject,
        assertion.nonce.clone(),
        expires_at,
    );
    if let Err(error) = assertion.answers(&challenge, now) {
        return Ok(Err(error.code()));
    }
    let key = connection
        .query_row(
            "select public_key from guard_presence_devices \
             where device_id = ?1 and revoked_at is null",
            [&assertion.device_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    let Some(key) = key else {
        return Ok(Err(DEVICE));
    };
    let Ok(message) = assertion.signing_bytes() else {
        return Ok(Err(SIGNATURE));
    };
    if !signed(&key, &message, &assertion.signature) {
        return Ok(Err(SIGNATURE));
    }
    let spent = connection.execute(
        "update guard_presence_challenges set spent_at = ?2 where nonce = ?1 and spent_at is null",
        params![assertion.nonce, spent_at],
    )?;
    if spent != 1 {
        return Ok(Err(CHALLENGE));
    }
    Ok(Ok(assertion.device_id.clone()))
}

fn signed(public_key: &str, message: &[u8], signature: &str) -> bool {
    if signature.len() > MAX_SIGNATURE_TEXT {
        return false;
    }
    let (Ok(key), Ok(signature)) = (
        URL_SAFE_NO_PAD.decode(public_key),
        URL_SAFE_NO_PAD.decode(signature),
    ) else {
        return false;
    };
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
        .verify(message, &signature)
        .is_ok()
}

fn device_id(key: &[u8]) -> String {
    let digest = hex::encode(Sha256::digest(key));
    format!("pd-{}", &digest[..32])
}

fn purpose_text(purpose: PresencePurposeV1) -> &'static str {
    match purpose {
        PresencePurposeV1::EffectAnswer => "effect-answer",
        PresencePurposeV1::MissionGrant => "mission-grant",
        PresencePurposeV1::DeviceEnroll => "device-enroll",
    }
}

#[cfg(test)]
#[path = "guard_store_presence_tests.rs"]
pub(crate) mod tests;
