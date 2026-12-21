//! Saved answers for held effects (GSB-T111, T113).
//!
//! The broker decides coverage from the effect it observed, never from the
//! text that led to it. Before it holds a crossing it asks the session's
//! releaser whether a saved answer covers the effect: Always allow on the
//! same class and key, or an unspent Allow once on the same digest. When
//! none does, the effect is held, or refused when it targets a destination
//! nobody pinned, and the releaser records a review with both choices.
//!
//! A releaser that cannot answer says [`Release::Ask`], so a store failure
//! holds the effect (S7). A session without a releaser holds every held
//! effect and records nothing, as before. On an unattended host nothing is
//! held: an effect no saved answer or mission grant covers is refused.

use std::fmt;

use guard_contracts::{
    compute_effect_digest, compute_effect_key, CredentialFamilyV1, EffectBindingV1, EffectClassId,
    EffectPreviewV1, EffectReviewKindV1, EffectTier, Sha256Hex,
};
use sha2::{Digest, Sha256};

use crate::http_effect;
use crate::request::Head;
use crate::session::Session;

/// One effect the broker would hold or refuse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldEffect {
    pub session: String,
    pub kind: EffectReviewKindV1,
    pub tier: EffectTier,
    pub binding: EffectBindingV1,
    pub preview: EffectPreviewV1,
}

/// Whether a saved answer covers an effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// No answer covers it: hold it, or refuse it, and record a review.
    Ask,
    /// An Allow once answer for this exact digest, now spent.
    Once,
    /// An Always allow answer for this class and key.
    Always,
    /// One use of a mission grant for this class and target, now claimed.
    Grant,
    /// An organization rule an administrator signed named this class and
    /// target, on a host where nobody answers reviews (GSR-T077). Only an
    /// unattended releaser returns it.
    Rule,
    /// Nothing covers it and no person answers reviews on this host: refuse
    /// it and record no review (GSB-T125).
    Refuse,
}

impl Release {
    pub fn releases(self) -> bool {
        matches!(
            self,
            Release::Once | Release::Always | Release::Grant | Release::Rule
        )
    }
}

/// The saved answers a session's effects are checked against.
pub trait EffectRelease: Send + Sync + fmt::Debug {
    /// Whether a saved answer covers `effect`. An Allow once answer is spent
    /// by the call that returns [`Release::Once`].
    fn release(&self, effect: &HeldEffect) -> Release;

    /// Record a review for an effect no answer covered. Recording the same
    /// digest twice keeps one review.
    fn ask(&self, effect: &HeldEffect);

    /// Whether no person answers reviews on this host: a CI runner or a
    /// scheduled job (GSB-T125). An effect nothing covers is then refused
    /// rather than held, and no review is recorded, since nobody would see
    /// it. Saved answers and mission grants issued ahead of time still apply.
    fn unattended(&self) -> bool {
        false
    }

    /// Told once a release has run: whether it reached the remote. An Allow
    /// once answer spent on a release that never left is put back, so the
    /// identical retry is released by it again.
    fn settled(&self, _effect: &HeldEffect, _sent: bool) {}
}

/// Check `effect` against the session's releaser, recording a review when
/// nothing covers it, or refusing it on an unattended host. Without a
/// releaser, nothing is released.
pub(crate) fn check(releaser: Option<&dyn EffectRelease>, effect: &HeldEffect) -> Release {
    check_gated(releaser, effect, || true)
}

/// [`check`], recording a review only when `may_ask` agrees. Saved answers
/// are consulted first whatever it says: the gate limits new reviews, never
/// an answer the person already gave.
pub(crate) fn check_gated(
    releaser: Option<&dyn EffectRelease>,
    effect: &HeldEffect,
    may_ask: impl FnOnce() -> bool,
) -> Release {
    let Some(releaser) = releaser else {
        return Release::Ask;
    };
    let release = releaser.release(effect);
    if release != Release::Ask {
        return release;
    }
    if releaser.unattended() {
        return Release::Refuse;
    }
    if may_ask() {
        releaser.ask(effect);
    }
    Release::Ask
}

/// The binding of a request on a pinned or named host: the class, the
/// host, method and path without its query as the target, the credential
/// the request would use, and the whole request as the payload: method,
/// target, the end-to-end headers it forwards and the body.
pub(crate) fn http_binding(
    class: &str,
    credential: Option<&str>,
    host: &str,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Option<EffectBindingV1> {
    let class = EffectClassId::try_from(class.to_owned()).ok()?;
    let target_digest = http_target_digest(host, method, target)?;
    let credential = match credential {
        Some(c) => Some(digest(&[c.as_bytes(), host.as_bytes()])?),
        None => None,
    };
    let key = compute_effect_key(&class, &target_digest, credential.as_ref(), &[]).ok()?;
    let headers = bound_headers(headers);
    let payload = digest(&[
        method.as_bytes(),
        target.as_bytes(),
        headers.as_bytes(),
        body,
    ])?;
    let digest = compute_effect_digest(&key, &payload).ok()?;
    Some(EffectBindingV1 { class, key, digest })
}

/// Headers the broker sets again on each forward, or that only carry the
/// connection or the lent credential. They stay out of the binding, so an
/// unchanged retry matches its answer.
const UNBOUND_HEADERS: &[&str] = &[
    "authorization",
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The forwarded end-to-end headers in one canonical text: names
/// lowercased, values trimmed, sorted, each `name:value` on its own line.
/// A changed `Content-Type` or added header is a different payload.
fn bound_headers(headers: &[(String, String)]) -> String {
    let mut bound: Vec<(String, &str)> = headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim()))
        .filter(|(name, _)| !UNBOUND_HEADERS.contains(&name.as_str()))
        .collect();
    bound.sort_unstable();
    bound
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect()
}

/// The proposal for a request refused on a host nobody pinned, when policy
/// could permit its class: both choices, bound to the class, host, method,
/// target and the end-to-end headers the request would forward. `unknown`
/// is never proposed, since no policy can permit it.
pub(crate) fn proposal(
    session: &str,
    class: &str,
    tier: EffectTier,
    host: &str,
    method: &str,
    target: &str,
    headers: &[(String, String)],
) -> Option<HeldEffect> {
    if class == crate::http_effect::UNKNOWN {
        return None;
    }
    Some(HeldEffect {
        session: session.to_owned(),
        kind: EffectReviewKindV1::Proposal,
        tier,
        binding: http_binding(class, None, host, method, target, headers, &[])?,
        preview: http_preview(host, method, target),
    })
}

/// The target digest of a request: its host, method and path without the
/// query. The effect key binds the same digest, so a policy rule that names
/// it selects exactly the requests an answer would.
pub(crate) fn http_target_digest(host: &str, method: &str, target: &str) -> Option<Sha256Hex> {
    let path = target.split(['?', '#']).next().unwrap_or("");
    digest(&[host.as_bytes(), method.as_bytes(), path.as_bytes()])
}

/// SHA-256 over length-prefixed parts, so no two part lists collide.
pub(crate) fn digest(parts: &[&[u8]]) -> Option<Sha256Hex> {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    Sha256Hex::try_from(hex::encode(hasher.finalize())).ok()
}

/// The preview of a request: its host, method and path without the query,
/// which can carry tokens.
pub(crate) fn http_preview(host: &str, method: &str, target: &str) -> EffectPreviewV1 {
    let path = target.split(['?', '#']).next().unwrap_or("");
    EffectPreviewV1::bounded(host, method, &[path.to_owned()])
}

/// A request a saved answer released, to settle once it is known whether
/// the request left: an Allow once answer it spent is put back when the
/// request never reached the host.
#[derive(Debug)]
pub(crate) struct Released(HeldEffect);

impl Released {
    pub(crate) fn settle(&self, session: &Session, sent: bool) {
        if let Some(releaser) = session.context.release.as_deref() {
            releaser.settled(&self.0, sent);
        }
    }
}

/// The saved answer that releases a request a cloud action pack or the
/// unknown rule holds (GSB-T111), if one does. The family's own refusals and
/// denied classes are never released; a held one records a review when no
/// answer covers it.
pub(crate) fn http_released(
    session: &Session,
    name: &str,
    head: &Head,
    family: CredentialFamilyV1,
    effect: http_effect::Classified,
    body: &[u8],
) -> Option<Released> {
    if effect.tier != EffectTier::HeldCrossing {
        return None;
    }
    let credential = serde_json::to_value(family)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned));
    let binding = http_binding(
        effect.id,
        credential.as_deref(),
        name,
        &head.method,
        &head.target,
        &head.forwarded_headers(),
        body,
    )?;
    let held = HeldEffect {
        session: session.id.clone(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding,
        preview: http_preview(name, &head.method, &head.target),
    };
    check(session.context.release.as_deref(), &held)
        .releases()
        .then_some(Released(held))
}

#[cfg(test)]
#[path = "effect_release_tests.rs"]
mod tests;
