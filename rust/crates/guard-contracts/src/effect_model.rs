//! The silent sandbox effect model: tiers, class names, effect keys and the
//! audit record (`contracts/effects/*.v1.schema.json`).
//!
//! A decision is bound to the effect observed at the boundary, never to the
//! command text that led to it. An effect key names class, target, credential
//! and the verified condition set; Always allow is saved against it. An effect
//! digest adds the exact payload identity; Allow once and presence
//! authorizations are bound to it. Targets and credentials enter only as
//! digests, so no record carries a raw path, host, ref or value.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::canonical_json::write_canonical_json;

/// Where an effect lands, from least to most strict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectTier {
    /// Stays in the box and is restorable. Runs; nothing is asked.
    Contained,
    /// Leaves the box with every contract condition verified. The broker performs it.
    RoutineCrossing,
    /// Irreversible, high blast, or unknown on a pinned destination. Queued for presence.
    HeldCrossing,
    /// Violates an invariant or targets an unpinned destination. An ordinary error.
    Denied,
}

impl EffectTier {
    /// Whether this tier reaches a person at all.
    pub fn asks_nobody(self) -> bool {
        matches!(self, Self::Contained | Self::RoutineCrossing)
    }

    /// S8: a contribution may set a tier only at least as strict as the built-in one.
    pub fn contribution_may_set(builtin: Self, contributed: Self) -> bool {
        contributed >= builtin
    }
}

/// What Guard reports for a harness and platform pair (S9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnforcementMode {
    /// S1 to S7 hold. No text review.
    Enforced,
    /// Guard's box cannot run; the harness's own sandbox is in force and verified.
    HarnessContained,
    /// Neither. The current review model applies.
    Advisory,
}

impl EnforcementMode {
    /// Whether the text review model stays on in this mode.
    pub fn keeps_text_review(self) -> bool {
        !matches!(self, Self::Enforced)
    }
}

/// Why a class name or digest was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectContractError {
    ClassId,
    Digest,
    Canonical,
}

impl fmt::Display for EffectContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ClassId => "effect_class_id_invalid",
            Self::Digest => "effect_digest_invalid",
            Self::Canonical => "effect_canonical_encoding_failed",
        })
    }
}

impl std::error::Error for EffectContractError {}

const CLASS_ID_MAX: usize = 96;
const UNKNOWN: &str = "unknown";

/// A catalog class name: `area.verb[.qualifier[.qualifier]]` in lower case, or `unknown`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EffectClassId(String);

impl EffectClassId {
    pub fn unknown() -> Self {
        Self(UNKNOWN.to_string())
    }

    pub fn is_unknown(&self) -> bool {
        self.0 == UNKNOWN
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether a policy selector (`git.push.force` or `git.push.*`) selects this class.
    pub fn selected_by(&self, selector: &str) -> bool {
        match selector.strip_suffix(".*") {
            Some(prefix) => {
                self.0.len() > prefix.len() + 1
                    && self.0.starts_with(prefix)
                    && self.0.as_bytes()[prefix.len()] == b'.'
            }
            None => self.0 == selector,
        }
    }
}

fn valid_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

impl TryFrom<String> for EffectClassId {
    type Error = EffectContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value == UNKNOWN {
            return Ok(Self(value));
        }
        let segments = value.split('.').count();
        let ok = value.len() <= CLASS_ID_MAX
            && (2..=4).contains(&segments)
            && value.split('.').all(valid_segment);
        if ok {
            Ok(Self(value))
        } else {
            Err(EffectContractError::ClassId)
        }
    }
}

impl From<EffectClassId> for String {
    fn from(value: EffectClassId) -> Self {
        value.0
    }
}

/// A lower-case hex SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Hex(String);

impl Sha256Hex {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn of(bytes: &[u8]) -> Self {
        Self(hex::encode(Sha256::digest(bytes)))
    }
}

impl TryFrom<String> for Sha256Hex {
    type Error = EffectContractError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let ok = value.len() == 64
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if ok {
            Ok(Self(value))
        } else {
            Err(EffectContractError::Digest)
        }
    }
}

impl From<Sha256Hex> for String {
    fn from(value: Sha256Hex) -> Self {
        value.0
    }
}

const EFFECT_KEY_DOMAIN: &str = "guard.effect-key.v1";
const EFFECT_DIGEST_DOMAIN: &str = "guard.effect-digest.v1";

/// The durable identity Always allow is saved against: class, target,
/// credential and the verified conditions. Condition order does not matter.
pub fn compute_effect_key(
    class: &EffectClassId,
    target: &Sha256Hex,
    credential: Option<&Sha256Hex>,
    conditions: &[&str],
) -> Result<Sha256Hex, EffectContractError> {
    let mut conditions: Vec<&str> = conditions.to_vec();
    conditions.sort_unstable();
    conditions.dedup();
    let value = json!({
        "domain": EFFECT_KEY_DOMAIN,
        "class": class.as_str(),
        "target": target.as_str(),
        "credential": credential.map(Sha256Hex::as_str),
        "conditions": conditions,
    });
    let mut out = Vec::new();
    write_canonical_json(&value, &mut out).map_err(|_| EffectContractError::Canonical)?;
    Ok(Sha256Hex::of(&out))
}

/// The identity of one concrete effect: the key plus the exact payload, such
/// as old and new object ids. Allow once and presence proofs bind this.
pub fn compute_effect_digest(
    key: &Sha256Hex,
    payload: &Sha256Hex,
) -> Result<Sha256Hex, EffectContractError> {
    let value =
        json!({"domain": EFFECT_DIGEST_DOMAIN, "key": key.as_str(), "payload": payload.as_str()});
    let mut out = Vec::new();
    write_canonical_json(&value, &mut out).map_err(|_| EffectContractError::Canonical)?;
    Ok(Sha256Hex::of(&out))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectClassSchemaVersion {
    #[serde(rename = "guard.effect-class.v1")]
    V1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectArea {
    Git,
    CodeHost,
    PackageInstall,
    PackagePublish,
    WebRead,
    CloudAction,
    RemoteDatabase,
    Message,
    Payment,
    RemoteMcp,
    HostTrigger,
    OutsideRoot,
    HostRun,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectTargetKind {
    GitRemoteRef,
    CodeHostRepository,
    PackageNameVersion,
    HttpOrigin,
    CloudResource,
    Database,
    Audience,
    McpTool,
    WorkspacePath,
    HostProgram,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectConditionV1 {
    pub id: String,
    pub summary: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EffectClassSource {
    BuiltIn,
    Contribution,
}

/// One effect catalog entry (`effect-class.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EffectClassV1 {
    pub schema_version: EffectClassSchemaVersion,
    pub id: EffectClassId,
    pub area: EffectArea,
    pub tier: EffectTier,
    pub summary: String,
    pub conditions: Vec<EffectConditionV1>,
    pub target: EffectTargetKind,
    pub preview: Vec<String>,
    pub relaxable: bool,
    pub source: EffectClassSource,
}

impl EffectClassV1 {
    /// Cross-field rules the schema states: `unknown` is held or denied and
    /// never relaxable; a contained class has no remote target.
    pub fn check(&self) -> Result<(), &'static str> {
        self.within_bounds()?;
        if self.id.is_unknown()
            && (self.area != EffectArea::Unknown || self.relaxable || self.tier.asks_nobody())
        {
            return Err("effect_class_unknown_must_be_strict");
        }
        if self.tier == EffectTier::Contained
            && !matches!(
                self.target,
                EffectTargetKind::WorkspacePath | EffectTargetKind::None
            )
        {
            return Err("effect_class_contained_has_remote_target");
        }
        Ok(())
    }
}
