//! A held push as an effect: its key and digest, the preview its review
//! shows, and whether a saved answer releases it.

use guard_contracts::{
    compute_effect_digest, compute_effect_key, EffectBindingV1, EffectClassId, EffectPreviewV1,
    EffectReviewKindV1, EffectTier, Sha256Hex,
};
use sha2::{Digest, Sha256};

use crate::effect_release::{self, HeldEffect, Release};
use crate::outbox_classify::PushClass;
use crate::outbox_queue::Entry;
use crate::outbox_remote::{PinnedRemote, Remote, Transport};
use crate::outbox_wire::{read_push, Push};

/// A release decision and the effect it was made for, so the outcome of the
/// send it allows reaches the releaser.
pub(crate) struct Decided {
    pub(crate) release: Release,
    effect: Option<HeldEffect>,
}

impl Decided {
    pub(crate) fn ask() -> Self {
        Self {
            release: Release::Ask,
            effect: None,
        }
    }

    /// Released by the caller's own authorization, with nothing saved spent.
    pub(crate) fn authorized() -> Self {
        Self {
            release: Release::Once,
            effect: None,
        }
    }

    /// Tell the session's releaser whether the send this decision released
    /// reached the remote: an answer spent on a send that never left is put
    /// back.
    pub(crate) fn settle(&self, transport: &Transport<'_>, sent: bool) {
        let releaser = transport.session.context.release.as_deref();
        if let (true, Some(effect), Some(releaser)) =
            (self.release.releases(), &self.effect, releaser)
        {
            releaser.settled(effect, sent);
        }
    }
}

/// Whether this push is released now: a saved answer or a grant covers it;
/// the review it raises is recorded and it stays held; or, on an unattended
/// host, it is refused.
pub(crate) fn released(
    transport: &Transport<'_>,
    class: PushClass,
    remote: &PinnedRemote,
    push: &Push<'_>,
    key: &str,
    digest: &str,
) -> Decided {
    let Some(effect) = held_effect(transport, class, remote, push, key, digest) else {
        return Decided::ask();
    };
    let release = effect_release::check(transport.session.context.release.as_deref(), &effect);
    Decided {
        release,
        effect: Some(effect),
    }
}

/// Whether a saved answer now covers a push that is already held. Its review
/// was recorded when it was held, so nothing is recorded again. On an
/// unattended host one nothing covers is [`Release::Refuse`]: nobody will
/// answer the review it already has (GSB-T125).
pub(crate) fn answered_since(transport: &Transport<'_>, entry: &Entry, digest: &str) -> Decided {
    let Some(releaser) = transport.session.context.release.as_deref() else {
        return Decided::ask();
    };
    let effect = read_push(&entry.body).and_then(|push| {
        held_effect(
            transport,
            entry.class,
            &entry.remote,
            &push,
            &entry.key,
            digest,
        )
    });
    let mut release = effect
        .as_ref()
        .map_or(Release::Ask, |effect| releaser.release(effect));
    if release == Release::Ask && releaser.unattended() {
        release = Release::Refuse;
    }
    Decided { release, effect }
}

/// The held push as the session's releaser sees it: its binding, and a
/// preview of the ref updates it would make.
fn held_effect(
    transport: &Transport<'_>,
    class: PushClass,
    remote: &PinnedRemote,
    push: &Push<'_>,
    key: &str,
    digest: &str,
) -> Option<HeldEffect> {
    let binding = EffectBindingV1 {
        class: EffectClassId::try_from(class.id().to_owned()).ok()?,
        key: Sha256Hex::try_from(key.to_owned()).ok()?,
        digest: Sha256Hex::try_from(digest.to_owned()).ok()?,
    };
    let items: Vec<String> = push
        .updates
        .iter()
        .map(|update| {
            if update.deletes() {
                format!("delete {}", update.name)
            } else {
                format!(
                    "{} {} -> {}",
                    update.name,
                    short_id(&update.old),
                    short_id(&update.new)
                )
            }
        })
        .collect();
    let destination = match &remote.remote {
        Remote::Https { host, path } => format!("{host}{path}"),
        Remote::Local { .. } => format!("local remote {}", short_id(&remote.id)),
    };
    Some(HeldEffect {
        session: transport.session.id.clone(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding,
        preview: EffectPreviewV1::bounded(&destination, "push", &items),
    })
}

fn short_id(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

/// The push's effect key, digest and target digest. The target names the
/// remote and the refs; the payload is the push itself.
pub(crate) fn effect(
    class: PushClass,
    remote: &PinnedRemote,
    push: &Push<'_>,
    payload: &str,
) -> Option<(String, String, String)> {
    let class_id = EffectClassId::try_from(class.id().to_owned()).ok()?;
    let mut refs: Vec<&str> = push.updates.iter().map(|u| u.name.as_str()).collect();
    refs.sort_unstable();
    let target = hash_hex(&format!("{}\n{}", remote.id, refs.join("\n")))?;
    let credential = match &remote.remote {
        Remote::Https { host, .. } => Some(hash_hex(&format!("git-https:{host}"))?),
        Remote::Local { .. } => None,
    };
    let key =
        compute_effect_key(&class_id, &target, credential.as_ref(), class.conditions()).ok()?;
    let payload = Sha256Hex::try_from(payload.to_owned()).ok()?;
    let digest = compute_effect_digest(&key, &payload).ok()?;
    Some((
        key.as_str().to_owned(),
        digest.as_str().to_owned(),
        target.as_str().to_owned(),
    ))
}

fn hash_hex(text: &str) -> Option<Sha256Hex> {
    Sha256Hex::try_from(hex::encode(Sha256::digest(text.as_bytes()))).ok()
}
