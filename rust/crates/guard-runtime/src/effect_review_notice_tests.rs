use guard_contracts::{
    compute_effect_digest, compute_effect_key, EffectBindingV1, EffectClassId, EffectPreviewV1,
    EffectReviewKindV1, EffectTier, Sha256Hex,
};
use guard_egress_broker::HeldEffect;

use super::{held, notice, TITLE};

const CENTER: &str = "http://127.0.0.1:4781/";

fn hex(byte: char) -> Sha256Hex {
    Sha256Hex::try_from(byte.to_string().repeat(64)).unwrap()
}

fn push() -> HeldEffect {
    let class = EffectClassId::try_from("git.push.force".to_owned()).unwrap();
    let key = compute_effect_key(&class, &hex('a'), None, &[]).unwrap();
    let digest = compute_effect_digest(&key, &hex('b')).unwrap();
    HeldEffect {
        session: "session-a".to_owned(),
        kind: EffectReviewKindV1::Held,
        tier: EffectTier::HeldCrossing,
        binding: EffectBindingV1 { class, key, digest },
        preview: EffectPreviewV1::bounded(
            "origin",
            "push",
            &["refs/heads/feature-a -> refs/heads/main".to_owned()],
        ),
    }
}

#[test]
fn the_notice_names_the_effect_and_opens_the_approval_center_without_a_session() {
    let effect = push();
    let shown = notice(&effect, CENTER);
    assert_eq!(
        shown.review_id,
        crate::guard_store_effect_reviews::review_id(&effect.binding.digest)
    );
    assert_eq!(shown.title, TITLE);
    assert_eq!(
        shown.message,
        "push to origin (git.push.force) is waiting for your approval in HOL Guard."
    );
    assert_eq!(shown.url, CENTER);
    assert!(!shown.url.contains('#') && !shown.url.contains('?'));
}

#[test]
fn a_home_with_no_approval_center_is_told_nothing_and_never_blocks() {
    // No locator in the home: nothing to open, so no notifier is started.
    let home = tempfile::tempdir().unwrap();
    held(home.path(), &push());
}
