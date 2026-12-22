//! The session's effect policy over a classified request (GSB-T160).

use super::*;

/// `effect` once the session's effect policy has read it (GSB-T160).
/// `target` is the request's target digest, which a policy rule may name.
/// The policy may tighten any class and relax only a relaxable one; a held
/// effect on a destination nobody pinned is still denied.
pub fn governed(
    policy: &EffectPolicySet,
    effect: Classified,
    crossing: Crossing,
    target: Option<&str>,
) -> Classified {
    let registry = EffectRegistry::built_in();
    let mut id = effect.id;
    let mut tier = policy.tier(registry, effect.id, effect.tier, target);
    // Each class that named the request is read, and the strictest answer
    // stands: a rule that holds either class holds the request, and relaxing
    // one never lets the request past what the other requires.
    if let Some(also) = effect.also {
        let other = policy.tier(
            registry,
            also,
            on_route(registry.tier(also), crossing),
            target,
        );
        if other > tier {
            (id, tier) = (also, other);
        }
    }
    Classified {
        id,
        tier: on_route(tier, crossing),
        also: None,
    }
}

/// `tier` on `crossing`: nobody can be asked about a destination nobody
/// pinned, so a held effect there is denied.
fn on_route(tier: EffectTier, crossing: Crossing) -> EffectTier {
    if crossing == Crossing::Unpinned && tier == EffectTier::HeldCrossing {
        EffectTier::Denied
    } else {
        tier
    }
}

/// [`credential`], then the session's effect policy over the request's
/// target digest.
pub(crate) fn credential_governed(
    context: &crate::policy::Context,
    request: &CredentialRequest<'_>,
) -> Classified {
    let digest =
        crate::effect_release::http_target_digest(request.host, request.method, request.target);
    credential_under(
        &context.effect_policy,
        &context.packs,
        request,
        digest.as_ref().map(|d| d.as_str()),
    )
}

/// [`credential`] under `policy`. A rule on any class a pack action names
/// for the request applies, not only on the strictest one the pack kept:
/// actions that share a target are all read, and the strictest answer
/// stands.
pub(crate) fn credential_under(
    policy: &EffectPolicySet,
    packs: &PackCatalog,
    request: &CredentialRequest<'_>,
    target: Option<&str>,
) -> Classified {
    let crossing = Crossing::Pinned {
        credential: request.credential,
    };
    let mut result = governed(policy, credential(packs, request), crossing, target);
    let registry = EffectRegistry::built_in();
    let lent = request.usage == Use::Lend;
    for class in packs.classes(request.host, request.method, request.target, lent) {
        let tier = policy.tier(
            registry,
            class,
            on_route(registry.tier(class), crossing),
            target,
        );
        let tier = on_route(tier, crossing);
        if tier > result.tier {
            result = Classified {
                id: class,
                tier,
                also: None,
            };
        }
    }
    result
}
