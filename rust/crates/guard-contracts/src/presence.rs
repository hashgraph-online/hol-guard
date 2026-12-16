//! Proof of presence for held effects (GSB-T122, PRD section 9.5).
//!
//! A held effect is released only by a person who is at the machine. Guard
//! Desktop, or a paired device, holds a signing key that platform biometrics
//! or the operating system's secure password prompt unlocks. The resident
//! issues a challenge for one request; the device signs an assertion that
//! names the same request, purpose, subject and nonce, with a short expiry;
//! the resident checks the signature against a key it pinned at enrollment
//! and spends the nonce, so an assertion works once.
//!
//! The subject binds what the person approved, not a request id alone: Allow
//! once binds the effect digest, Always allow binds the effect key, and a
//! mission grant binds its class, target, use count and expiry. An assertion
//! for one of these says nothing about another.
//!
//! This module holds the shapes and the bytes that are signed. Signature
//! verification and the nonce ledger live in the resident; none of this text
//! is ever shown to an agent.

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::canonical_json::write_canonical_json;
use crate::effect_model::{EffectClassId, Sha256Hex};
use crate::effect_review::{EffectBindingV1, EffectChoiceV1};

pub const PRESENCE_CHALLENGE_SCHEMA: &str = "guard.presence-challenge.v1";
pub const PRESENCE_ASSERTION_SCHEMA: &str = "guard.presence-assertion.v1";
const PRESENCE_SIGNING_DOMAIN: &str = "guard.presence.v1";
const PRESENCE_SUBJECT_DOMAIN: &str = "guard.presence-subject.v1";

/// The longest an assertion may live, from signing to expiry.
pub const MAX_PRESENCE_LIFETIME_SECS: i64 = 120;
/// How far a device clock may run ahead of the resident's.
pub const PRESENCE_CLOCK_SKEW_SECS: i64 = 30;
/// A challenge nonce: 32 random bytes, lowercase hex.
pub const PRESENCE_NONCE_HEX: usize = 64;
/// Request and device ids are short ASCII.
const MAX_ID_BYTES: usize = 128;
/// The most uses one mission grant may carry, the workflow-capability bound.
pub const MAX_GRANT_USES: u32 = 50;
/// The longest a mission grant may stay open: one day, the longest a
/// workflow capability may live.
pub const MAX_GRANT_LIFETIME_SECS: i64 = 24 * 60 * 60;

/// What a person approves with an assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PresencePurposeV1 {
    /// An answer to one held-effect review.
    EffectAnswer,
    /// A mission grant issued ahead of the effects it releases.
    MissionGrant,
    /// Pinning another device, approved on one already pinned.
    DeviceEnroll,
}

/// How the device confirmed the person. Informational: the resident trusts
/// the pinned key, whose platform access control requires one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PresenceMethodV1 {
    PlatformBiometrics,
    SecurePasswordPrompt,
    PairedDevice,
}

/// Why an assertion does not answer a challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceError {
    Schema,
    Shape,
    Mismatch,
    NotYetValid,
    Expired,
    Lifetime,
}

impl PresenceError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Schema => "presence_schema",
            Self::Shape => "presence_shape",
            Self::Mismatch => "presence_mismatch",
            Self::NotYetValid => "presence_not_yet_valid",
            Self::Expired => "presence_expired",
            Self::Lifetime => "presence_lifetime",
        }
    }
}

/// What the resident asks a device to sign for one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresenceChallengeV1 {
    pub schema: String,
    pub request_id: String,
    pub purpose: PresencePurposeV1,
    pub subject: Sha256Hex,
    pub nonce: String,
    /// Unix seconds.
    pub expires_at: i64,
}

impl PresenceChallengeV1 {
    pub fn new(
        request_id: &str,
        purpose: PresencePurposeV1,
        subject: Sha256Hex,
        nonce: String,
        expires_at: i64,
    ) -> Self {
        Self {
            schema: PRESENCE_CHALLENGE_SCHEMA.to_owned(),
            request_id: request_id.to_owned(),
            purpose,
            subject,
            nonce,
            expires_at,
        }
    }
}

/// A device's signed statement that a person approved one subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresenceAssertionV1 {
    pub schema: String,
    pub device_id: String,
    pub request_id: String,
    pub purpose: PresencePurposeV1,
    pub subject: Sha256Hex,
    pub nonce: String,
    pub method: PresenceMethodV1,
    /// Unix seconds.
    pub issued_at: i64,
    /// Unix seconds.
    pub expires_at: i64,
    /// ECDSA P-256 with SHA-256 over [`Self::signing_bytes`], ASN.1 DER,
    /// base64url without padding.
    pub signature: String,
}

impl PresenceAssertionV1 {
    /// The exact bytes the device signs: every field but the signature, in
    /// canonical JSON under a fixed domain.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, PresenceError> {
        let value = json!({
            "domain": PRESENCE_SIGNING_DOMAIN,
            "schema": self.schema,
            "deviceId": self.device_id,
            "requestId": self.request_id,
            "purpose": self.purpose,
            "subject": self.subject,
            "nonce": self.nonce,
            "method": self.method,
            "issuedAt": self.issued_at,
            "expiresAt": self.expires_at,
        });
        let mut out = Vec::new();
        write_canonical_json(&value, &mut out).map_err(|_| PresenceError::Shape)?;
        Ok(out)
    }

    /// Whether this assertion answers `challenge` at `now` (unix seconds).
    /// The signature is checked separately, against the pinned device key.
    pub fn answers(&self, challenge: &PresenceChallengeV1, now: i64) -> Result<(), PresenceError> {
        if self.schema != PRESENCE_ASSERTION_SCHEMA || challenge.schema != PRESENCE_CHALLENGE_SCHEMA
        {
            return Err(PresenceError::Schema);
        }
        if !short_id(&self.device_id) || !short_id(&self.request_id) || !nonce(&self.nonce) {
            return Err(PresenceError::Shape);
        }
        if self.request_id != challenge.request_id
            || self.purpose != challenge.purpose
            || self.subject != challenge.subject
            || self.nonce != challenge.nonce
        {
            return Err(PresenceError::Mismatch);
        }
        if self.expires_at <= self.issued_at
            || self
                .expires_at
                .checked_sub(self.issued_at)
                .is_none_or(|lifetime| lifetime > MAX_PRESENCE_LIFETIME_SECS)
            || self.expires_at > challenge.expires_at
        {
            return Err(PresenceError::Lifetime);
        }
        if self.issued_at > now.saturating_add(PRESENCE_CLOCK_SKEW_SECS) {
            return Err(PresenceError::NotYetValid);
        }
        if now >= self.expires_at || now >= challenge.expires_at {
            return Err(PresenceError::Expired);
        }
        Ok(())
    }
}

/// The subject an effect answer binds: Allow once the digest, Always allow
/// the key, each with the class.
pub fn answer_subject(
    choice: EffectChoiceV1,
    effect: &EffectBindingV1,
) -> Result<Sha256Hex, PresenceError> {
    let bound = match choice {
        EffectChoiceV1::AllowOnce => &effect.digest,
        EffectChoiceV1::AlwaysAllow => &effect.key,
    };
    subject(&json!({
        "domain": PRESENCE_SUBJECT_DOMAIN,
        "purpose": PresencePurposeV1::EffectAnswer,
        "choice": choice,
        "class": effect.class,
        "bound": bound,
    }))
}

/// The subject a person approves when pinning another device's key.
pub fn enroll_subject(public_key: &str) -> Result<Sha256Hex, PresenceError> {
    subject(&json!({
        "domain": PRESENCE_SUBJECT_DOMAIN,
        "purpose": PresencePurposeV1::DeviceEnroll,
        "publicKey": public_key,
    }))
}

/// A pre-authorization for one held class on one target (GSB-T124): "this
/// session may publish this package once".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MissionGrantV1 {
    pub class: EffectClassId,
    pub target: Sha256Hex,
    pub uses: u32,
    /// Unix seconds.
    pub expires_at: i64,
}

impl MissionGrantV1 {
    /// Bounds a grant must keep to be issued at `now`.
    pub fn check(&self, now: i64) -> Result<(), &'static str> {
        if self.class.is_unknown() {
            return Err("mission_grant_unknown_class");
        }
        if self.uses == 0 || self.uses > MAX_GRANT_USES {
            return Err("mission_grant_uses");
        }
        if self.expires_at <= now || self.expires_at - now > MAX_GRANT_LIFETIME_SECS {
            return Err("mission_grant_expiry");
        }
        Ok(())
    }

    /// The subject a person approves when issuing this grant.
    pub fn subject(&self) -> Result<Sha256Hex, PresenceError> {
        subject(&json!({
            "domain": PRESENCE_SUBJECT_DOMAIN,
            "purpose": PresencePurposeV1::MissionGrant,
            "class": self.class,
            "target": self.target,
            "uses": self.uses,
            "expiresAt": self.expires_at,
        }))
    }
}

fn subject(value: &serde_json::Value) -> Result<Sha256Hex, PresenceError> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out).map_err(|_| PresenceError::Shape)?;
    Ok(Sha256Hex::of(&out))
}

fn short_id(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_ID_BYTES
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Whether `text` has the shape of a challenge nonce.
pub fn nonce(text: &str) -> bool {
    text.len() == PRESENCE_NONCE_HEX && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
#[path = "presence_tests.rs"]
mod tests;
