//! The effect policy the broker reads each class against (GSB-T160).
//!
//! The policy lives beside the gate, in `effect-policies-v1.json` in the
//! Guard home, which every contained run is denied:
//!
//! ```json
//! {"schema": "guard.effect-policies.v1",
//!  "policies": [{"schemaVersion": "guard.effect-policy.v1", ...}]}
//! ```
//!
//! No file means no rules: every class keeps its tier's default. A file
//! that is there and fails any check (linked, too large, writable or owned
//! by another user, malformed, outside the schema's bounds, a selector that
//! names no class, a rule that relaxes a class the built-in table fixes)
//! does not load, and the caller then gives the session no broker at all.
//! A damaged policy can not quietly drop the rules it held.

use std::path::{Path, PathBuf};

use guard_contracts::{EffectPolicySet, EffectPolicyV1, EffectRegistry};

use crate::Profile;
use serde::{Deserialize, Serialize};

/// The policy file's name inside the Guard home.
pub const EFFECT_POLICY_FILE: &str = "effect-policies-v1.json";
/// The policy file's schema.
pub const EFFECT_POLICY_SCHEMA: &str = "guard.effect-policies.v1";
/// The most policy documents one file holds: built-in presets, an
/// organization's and the person's own.
pub const MAX_POLICIES: usize = 8;
const MAX_POLICY_BYTES: u64 = 256 * 1024;

/// The stored document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectPolicies {
    pub schema: String,
    pub policies: Vec<EffectPolicyV1>,
}

impl EffectPolicies {
    pub fn new(policies: Vec<EffectPolicyV1>) -> Self {
        Self {
            schema: EFFECT_POLICY_SCHEMA.to_owned(),
            policies,
        }
    }

    /// The compiled set, or the code of the first check it fails.
    pub fn compile(&self) -> Result<EffectPolicySet, &'static str> {
        if self.schema != EFFECT_POLICY_SCHEMA || self.policies.len() > MAX_POLICIES {
            return Err("effect_policy_file_out_of_bounds");
        }
        EffectPolicySet::compile(EffectRegistry::built_in(), &self.policies).map_err(|e| e.code())
    }
}

pub fn effect_policy_path(guard_home: &Path) -> PathBuf {
    guard_home.join(EFFECT_POLICY_FILE)
}

/// The compiled policy under `guard_home`: empty when there is no file,
/// and an error code when a file is there and does not load.
pub fn load(guard_home: &Path) -> Result<EffectPolicySet, &'static str> {
    stored(guard_home)?.compile()
}

/// The policy a session under `profile` runs with: the stored policy, and
/// under the strict profile the built-in strict preset as well (GSB-T162).
/// The preset only tightens, so a stored rule cannot undo it.
pub fn load_for(guard_home: &Path, profile: Profile) -> Result<EffectPolicySet, &'static str> {
    let mut stored = stored(guard_home)?;
    stored.compile()?;
    if profile == Profile::Strict {
        stored
            .policies
            .push(guard_contracts::strict_preset().clone());
    }
    EffectPolicySet::compile(EffectRegistry::built_in(), &stored.policies).map_err(|e| e.code())
}

/// The stored document itself, for showing it: empty when there is no file,
/// and the code of the first check it fails when it would not load.
pub fn stored_document(guard_home: &Path) -> Result<EffectPolicies, &'static str> {
    let stored = stored(guard_home)?;
    stored.compile()?;
    Ok(stored)
}

/// [`load_for`] on a host where no person answers reviews when
/// `unattended` is set: there no stored rule releases a held class
/// (GSB-T125).
pub fn load_on(
    guard_home: &Path,
    profile: Profile,
    unattended: bool,
) -> Result<EffectPolicySet, &'static str> {
    let set = load_for(guard_home, profile)?;
    Ok(if unattended { set.unattended() } else { set })
}

fn stored(guard_home: &Path) -> Result<EffectPolicies, &'static str> {
    let path = effect_policy_path(guard_home);
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(EffectPolicies::new(Vec::new()))
        }
        Err(_) => return Err("effect_policy_file_unreadable"),
        Ok(metadata) if shared(&metadata) => return Err("effect_policy_file_unreadable"),
        Ok(_) => {}
    }
    let bytes = crate::gate::read_private_bytes(&path, MAX_POLICY_BYTES)
        .ok_or("effect_policy_file_unreadable")?;
    serde_json::from_slice(&bytes).map_err(|_| "effect_policy_file_malformed")
}

/// Whether anyone but the owner may read or change the file. A policy is
/// stored owner-only, so a file others can read was not stored by Guard.
#[cfg(unix)]
fn shared(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.mode() & 0o077 != 0
}

#[cfg(not(unix))]
fn shared(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// Store `policies` under `guard_home`, owner-only, by rename, after the
/// same checks [`load`] applies. A document `load` would reject is refused
/// and the stored one kept.
pub fn write(guard_home: &Path, policies: &EffectPolicies) -> std::io::Result<()> {
    let invalid = |code: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidInput, code);
    policies.compile().map_err(invalid)?;
    let mut text = serde_json::to_vec(policies).map_err(std::io::Error::other)?;
    text.push(b'\n');
    if text.len() as u64 > MAX_POLICY_BYTES {
        return Err(invalid("effect_policy_file_out_of_bounds"));
    }
    crate::custody::replace(&effect_policy_path(guard_home), &text)
}

/// Remove the policy file. Removing one that is not there succeeds.
pub fn clear(guard_home: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(effect_policy_path(guard_home)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "effect_policy_file_tests.rs"]
mod tests;
