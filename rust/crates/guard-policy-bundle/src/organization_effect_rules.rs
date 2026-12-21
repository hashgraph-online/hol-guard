//! Signed organization rules that release a held effect on an unattended
//! host (GSR-T077, GSB-T125, PRD 9.5).
//!
//! On a host where nobody answers reviews, a held class is released by a
//! mission grant issued ahead of time, or by a rule an administrator signed
//! with a key that lives on a device outside the host. This module decides
//! the second case and nothing else: it holds no key that signs, it checks a
//! signature against a key the machine's managed policy already anchors with
//! the verification code the policy bundle uses, and it matches the rule
//! against the one effect.
//!
//! A rule names exact class ids and the effect keys it covers, each with a
//! window. It releases a class only when the built-in registry marks the
//! class relaxable and held by default. `unknown`, a held class that is not
//! relaxable and every denied class are never released by a rule, however
//! it was signed. A document that does not verify yields no rule at all.
//!
//! The signed material is the domain label and the payload text exactly as
//! it is stored, so no canonical form has to agree between signer and host.

use guard_contracts::{EffectBindingV1, EffectRegistry, EffectTier, Sha256Hex};
use serde_json::{Map, Value};

use crate::policy_bundle_crypto::{parse_public_key, strict_base64_decode, verify_pss, SaltMode};
use crate::policy_bundle_keys::{key_is_current, resolve_key, Key, KEY_PURPOSE};
use crate::policy_bundle_time::strict_utc_micros;

/// The document's schema.
pub const SCHEMA: &str = "guard.organization-effect-rules.v1";
/// The most bytes a document may have.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
const DOMAIN: &[u8] = b"guard.organization-effect-rules.v1\n";
const MINIMUM_RSA_BITS: usize = 2048;
const MAX_RULES: usize = 64;
const MAX_CLASSES: usize = 8;
const MAX_TARGETS: usize = 256;
const MAX_ID_CHARS: usize = 128;

/// The rule that released an effect, and the key that signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRelease {
    pub rule_id: String,
    pub key_id: String,
}

struct Envelope {
    schema: String,
    key_id: String,
    signature: String,
    payload: String,
}

struct Payload {
    workspace_id: String,
    rules: Vec<Rule>,
}

struct Rule {
    id: String,
    classes: Vec<String>,
    target_digests: Vec<Sha256Hex>,
    not_before: String,
    expires_at: String,
}

const MALFORMED: &str = "organization_rule_malformed";

/// The members of `value` when it is an object with exactly `fields`.
fn exact<'a>(value: &'a Value, fields: &[&str]) -> Result<&'a Map<String, Value>, &'static str> {
    match value {
        Value::Object(map)
            if map.len() == fields.len() && fields.iter().all(|f| map.contains_key(*f)) =>
        {
            Ok(map)
        }
        _ => Err(MALFORMED),
    }
}

fn text(map: &Map<String, Value>, field: &str) -> Result<String, &'static str> {
    match map.get(field) {
        Some(Value::String(text)) => Ok(text.clone()),
        _ => Err(MALFORMED),
    }
}

fn list<'a>(map: &'a Map<String, Value>, field: &str) -> Result<&'a Vec<Value>, &'static str> {
    match map.get(field) {
        Some(Value::Array(items)) => Ok(items),
        _ => Err(MALFORMED),
    }
}

fn texts(map: &Map<String, Value>, field: &str) -> Result<Vec<String>, &'static str> {
    list(map, field)?
        .iter()
        .map(|item| match item {
            Value::String(text) => Ok(text.clone()),
            _ => Err(MALFORMED),
        })
        .collect()
}

impl Envelope {
    fn parse(document: &[u8]) -> Result<Self, &'static str> {
        let value: Value = serde_json::from_slice(document).map_err(|_| MALFORMED)?;
        let map = exact(&value, &["schema", "keyId", "signature", "payload"])?;
        Ok(Self {
            schema: text(map, "schema")?,
            key_id: text(map, "keyId")?,
            signature: text(map, "signature")?,
            payload: text(map, "payload")?,
        })
    }
}

impl Payload {
    fn parse(payload: &str) -> Result<Self, &'static str> {
        let value: Value = serde_json::from_str(payload).map_err(|_| MALFORMED)?;
        let map = exact(&value, &["workspaceId", "rules"])?;
        let items = list(map, "rules")?;
        if items.len() > MAX_RULES {
            return Err("organization_rule_out_of_bounds");
        }
        Ok(Self {
            workspace_id: text(map, "workspaceId")?,
            rules: items.iter().map(Rule::parse).collect::<Result<_, _>>()?,
        })
    }
}

impl Rule {
    fn parse(value: &Value) -> Result<Self, &'static str> {
        let map = exact(
            value,
            &["id", "classes", "targetDigests", "notBefore", "expiresAt"],
        )?;
        let target_digests = texts(map, "targetDigests")?
            .into_iter()
            .map(|digest| Sha256Hex::try_from(digest).map_err(|_| MALFORMED))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            id: text(map, "id")?,
            classes: texts(map, "classes")?,
            target_digests,
            not_before: text(map, "notBefore")?,
            expires_at: text(map, "expiresAt")?,
        })
    }
}

/// Whether the class could ever be released by a rule: held by default, not
/// `unknown`, and marked relaxable by the built-in table.
pub fn class_is_relaxable(registry: &EffectRegistry, class: &str) -> bool {
    registry.get(class).is_some_and(|entry| {
        entry.relaxable
            && !entry.id.is_unknown()
            && registry.tier(class) == EffectTier::HeldCrossing
    })
}

/// The rule in `document` that releases `binding` at `tier` at time `now`
/// (seconds since the epoch), or the code of the first check that refused.
/// `anchored` is the keys the machine's managed policy anchors.
pub fn release(
    document: &[u8],
    anchored: &[Key],
    registry: &EffectRegistry,
    binding: &EffectBindingV1,
    tier: EffectTier,
    now: f64,
) -> Result<RuleRelease, &'static str> {
    let class = binding.class.as_str();
    if tier != EffectTier::HeldCrossing || !class_is_relaxable(registry, class) {
        return Err("organization_rule_class_not_relaxable");
    }
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err("organization_rule_document_too_large");
    }
    let envelope = Envelope::parse(document)?;
    if envelope.schema != SCHEMA {
        return Err("organization_rule_schema");
    }
    let key = resolve_key(&envelope.key_id, anchored).ok_or("organization_rule_key_unanchored")?;
    if key.purpose != KEY_PURPOSE || !key_is_current(key, now, true) {
        return Err("organization_rule_key_not_current");
    }
    let workspace = key
        .workspace_id
        .as_deref()
        .ok_or("organization_rule_key_unscoped")?;
    verify(key, &envelope)?;
    let payload = Payload::parse(&envelope.payload)?;
    if payload.workspace_id != workspace {
        return Err("organization_rule_workspace");
    }
    let mut matched = None;
    for rule in &payload.rules {
        bounded(rule)?;
        if matched.is_none() && covers(rule, binding, now)? {
            matched = Some(rule.id.clone());
        }
    }
    matched
        .map(|rule_id| RuleRelease {
            rule_id,
            key_id: key.key_id.clone(),
        })
        .ok_or("organization_rule_no_match")
}

fn verify(key: &Key, envelope: &Envelope) -> Result<(), &'static str> {
    let public_key =
        parse_public_key(&key.public_key_pem).map_err(|_| "organization_rule_key_invalid")?;
    if public_key.bit_length() < MINIMUM_RSA_BITS {
        return Err("organization_rule_key_invalid");
    }
    let signature =
        strict_base64_decode(&envelope.signature).ok_or("organization_rule_signature_invalid")?;
    let mut material = DOMAIN.to_vec();
    material.extend_from_slice(envelope.payload.as_bytes());
    if verify_pss(&public_key, &signature, &material, SaltMode::Auto) {
        Ok(())
    } else {
        Err("organization_rule_signature_invalid")
    }
}

/// A rule that is unbounded, unnamed or has no window is a malformed
/// document, so a signed rule cannot cover every target or never expire.
fn bounded(rule: &Rule) -> Result<(), &'static str> {
    let named = !rule.id.trim().is_empty() && rule.id.chars().count() <= MAX_ID_CHARS;
    let classes = (1..=MAX_CLASSES).contains(&rule.classes.len())
        && rule.classes.iter().all(|class| !class.contains('*'));
    let targets = (1..=MAX_TARGETS).contains(&rule.target_digests.len());
    let window = match (
        strict_utc_micros(&rule.not_before),
        strict_utc_micros(&rule.expires_at),
    ) {
        (Some(from), Some(until)) => from < until,
        _ => false,
    };
    if named && classes && targets && window {
        Ok(())
    } else {
        Err("organization_rule_out_of_bounds")
    }
}

fn covers(rule: &Rule, binding: &EffectBindingV1, now: f64) -> Result<bool, &'static str> {
    let from = strict_utc_micros(&rule.not_before).ok_or("organization_rule_out_of_bounds")?;
    let until = strict_utc_micros(&rule.expires_at).ok_or("organization_rule_out_of_bounds")?;
    let now = now * 1_000_000.0;
    Ok(now >= from as f64
        && now <= until as f64
        && rule
            .classes
            .iter()
            .any(|class| class == binding.class.as_str())
        && rule.target_digests.contains(&binding.key))
}

#[cfg(test)]
#[path = "organization_effect_rules_tests.rs"]
mod tests;
