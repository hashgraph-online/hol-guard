use super::*;
use crate::effect_model::{compute_effect_digest, compute_effect_key};

fn hex(fill: char) -> Sha256Hex {
    Sha256Hex::try_from(fill.to_string().repeat(64)).unwrap()
}

fn class(id: &str) -> EffectClassId {
    EffectClassId::try_from(id.to_owned()).unwrap()
}

fn binding(id: &str, target: char, payload: char) -> EffectBindingV1 {
    let class = class(id);
    let key = compute_effect_key(&class, &hex(target), Some(&hex('c')), &[]).unwrap();
    let digest = compute_effect_digest(&key, &hex(payload)).unwrap();
    EffectBindingV1 { class, key, digest }
}

fn always(effect: &EffectBindingV1) -> EffectDecisionV1 {
    EffectDecisionV1 {
        choice: EffectChoiceV1::AlwaysAllow,
        class: effect.class.clone(),
        key: effect.key.clone(),
        digest: None,
    }
}

#[test]
fn always_allow_on_a_routine_key_never_covers_a_held_variant_on_the_same_target() {
    let routine = binding("git.push.routine", 'a', 'd');
    let force = binding("git.push.force", 'a', 'd');
    let saved = always(&routine);
    assert!(saved.covers(&routine));
    assert!(saved.covers(&binding("git.push.routine", 'a', 'e')));
    assert!(!saved.covers(&force));
    // The class must match even when a key is replayed under another class.
    let forged = EffectBindingV1 {
        class: force.class.clone(),
        ..routine.clone()
    };
    assert!(!saved.covers(&forged));
    assert!(!saved.covers(&binding("git.push.routine", 'b', 'd')));
}

#[test]
fn allow_once_covers_only_the_digest_it_names() {
    let first = binding("cloud.delete.held", 'a', 'd');
    let next = binding("cloud.delete.held", 'a', 'e');
    let once = EffectDecisionV1 {
        choice: EffectChoiceV1::AllowOnce,
        class: first.class.clone(),
        key: first.key.clone(),
        digest: Some(first.digest.clone()),
    };
    assert!(once.covers(&first));
    assert!(!once.covers(&next));
    let without = EffectDecisionV1 {
        digest: None,
        ..once
    };
    assert!(!without.covers(&first));
}

#[test]
fn every_review_offers_both_choices_with_the_narrowest_preselected() {
    let effect = binding("git.push.force", 'a', 'd');
    let preview = EffectPreviewV1::bounded("origin", "push", &["refs/heads/main".to_owned()]);
    let review = EffectReviewV1::new(
        "r1".to_owned(),
        EffectReviewKindV1::Held,
        &effect,
        EffectTier::HeldCrossing,
        preview.clone(),
        false,
    );
    review.check().unwrap();
    assert_eq!(review.choices, EffectChoiceV1::ALL);
    assert_eq!(review.preselected, EffectChoiceV1::AllowOnce);
    assert!(review.presence_required);
    let proposal = EffectReviewV1::new(
        "r2".to_owned(),
        EffectReviewKindV1::Proposal,
        &effect,
        EffectTier::Denied,
        preview,
        false,
    );
    proposal.check().unwrap();
    assert_eq!(proposal.choices, EffectChoiceV1::ALL);

    let mut once_only = review.clone();
    once_only.choices = vec![EffectChoiceV1::AllowOnce];
    assert_eq!(once_only.check(), Err("effect_review_choices"));
    let mut wide = review.clone();
    wide.preselected = EffectChoiceV1::AlwaysAllow;
    assert_eq!(wide.check(), Err("effect_review_preselected"));
    let mut absent = review.clone();
    absent.presence_required = false;
    assert_eq!(absent.check(), Err("effect_review_presence"));
    let mut routine = review;
    routine.tier = EffectTier::RoutineCrossing;
    assert_eq!(routine.check(), Err("effect_review_tier"));
}

#[test]
fn previews_are_bounded() {
    let long = "é".repeat(MAX_PREVIEW_TEXT);
    let items: Vec<String> = (0..MAX_PREVIEW_ITEMS + 5).map(|i| i.to_string()).collect();
    let preview = EffectPreviewV1::bounded(&long, "push", &items);
    assert!(preview.destination.len() <= MAX_PREVIEW_TEXT);
    assert!(preview.destination.chars().all(|c| c == 'é'));
    assert_eq!(preview.items.len(), MAX_PREVIEW_ITEMS);
    assert_eq!(preview.items.last().unwrap(), "and 6 more not shown");
    let whole: Vec<String> = (0..MAX_PREVIEW_ITEMS).map(|i| i.to_string()).collect();
    assert_eq!(EffectPreviewV1::bounded("d", "push", &whole).items, whole);
}

#[test]
fn reviews_refuse_unknown_fields() {
    let effect = binding("git.push.force", 'a', 'd');
    let review = EffectReviewV1::new(
        "r1".to_owned(),
        EffectReviewKindV1::Held,
        &effect,
        EffectTier::HeldCrossing,
        EffectPreviewV1::bounded("origin", "push", &[]),
        false,
    );
    let mut value = serde_json::to_value(&review).unwrap();
    assert_eq!(
        value["choices"],
        serde_json::json!(["allow-once", "always-allow"])
    );
    value["extra"] = serde_json::json!(true);
    assert!(serde_json::from_value::<EffectReviewV1>(value).is_err());
}
