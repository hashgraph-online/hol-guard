//! A held package download as a review (GSB-T182).
//!
//! When the broker holds an artifact (no verdict, too young, or other bytes
//! than the verdict names), it asks the session's releaser whether a saved
//! answer covers it, and records a review with both choices when none does.
//! The review binds the artifact itself: its ecosystem, name, version and
//! the integrity hash of the bytes the registry served. Always allow covers
//! those exact bytes in later sessions, and Allow once covers one download
//! of them from the same host. Other bytes under the same name and version
//! are a different key and are held again.

use guard_contracts::{
    compute_effect_digest, compute_effect_key, EffectBindingV1, EffectClassId, EffectPreviewV1,
    EffectReviewKindV1, EffectTier, Sha256Hex,
};
use sha2::{Digest, Sha256};

use crate::effect_release::HeldEffect;
use crate::registry_verdict::{Artifact, Ecosystem, HoldReason};

/// The effect class of a package download the broker could not clear.
pub const CLASS: &str = "package.install.held";

/// The review for one held artifact, or `None` when no binding can be
/// built, which leaves the artifact held.
pub(crate) fn held(
    session: &str,
    host: &str,
    artifact: &Artifact,
    sha512: &str,
    reason: &HoldReason,
) -> Option<HeldEffect> {
    Some(HeldEffect {
        session: session.to_owned(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding: binding(host, artifact, sha512)?,
        preview: preview(host, artifact, sha512, reason),
    })
}

/// The class, the artifact and its bytes as the key, and the host the
/// download came from as part of the payload.
pub fn binding(host: &str, artifact: &Artifact, sha512: &str) -> Option<EffectBindingV1> {
    let class = EffectClassId::try_from(CLASS.to_owned()).ok()?;
    let ecosystem = ecosystem(artifact.ecosystem);
    let target = digest(&[
        ecosystem.as_bytes(),
        artifact.name.as_bytes(),
        artifact.version.as_bytes(),
        sha512.as_bytes(),
    ])?;
    let key = compute_effect_key(&class, &target, None, &[]).ok()?;
    let payload = digest(&[target.as_str().as_bytes(), host.as_bytes()])?;
    let digest = compute_effect_digest(&key, &payload).ok()?;
    Some(EffectBindingV1 { class, key, digest })
}

/// What the person sees: the package, why it was held, and a short form of
/// the integrity hash so two reviews for different bytes look different.
fn preview(host: &str, artifact: &Artifact, sha512: &str, reason: &HoldReason) -> EffectPreviewV1 {
    let why = match reason {
        HoldReason::Unknown => "no verdict for this version yet",
        HoldReason::Young => "released less than the minimum age ago",
        HoldReason::Different => "the registry served other bytes than the verdict names",
    };
    let short: String = sha512.chars().take(16).collect();
    let items = [
        format!(
            "{} {}@{}",
            ecosystem(artifact.ecosystem),
            artifact.name,
            artifact.version
        ),
        why.to_owned(),
        format!("sha512 {short}"),
    ];
    EffectPreviewV1::bounded(host, "install", &items)
}

fn ecosystem(ecosystem: Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Npm => "npm",
        Ecosystem::PyPi => "pypi",
    }
}

/// SHA-256 over length-prefixed parts, so no two part lists collide.
fn digest(parts: &[&[u8]]) -> Option<Sha256Hex> {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    Sha256Hex::try_from(hex::encode(hasher.finalize())).ok()
}

#[cfg(test)]
#[path = "package_effect_tests.rs"]
mod tests;
