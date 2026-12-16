use super::*;

fn widget(version: &str) -> Artifact {
    Artifact {
        ecosystem: Ecosystem::Npm,
        name: "example-widget".into(),
        version: version.into(),
    }
}

const BYTES: &str = "c2hhNTEyLW9uZQ";
const OTHER: &str = "c2hhNTEyLXR3bw";
const HOST: &str = "registry.example.test";

#[test]
fn the_class_is_a_valid_effect_class() {
    assert!(EffectClassId::try_from(CLASS.to_owned()).is_ok());
}

#[test]
fn the_same_bytes_share_a_key_and_other_bytes_do_not() {
    let one = binding(HOST, &widget("1.0.0"), BYTES).unwrap();
    let again = binding(HOST, &widget("1.0.0"), BYTES).unwrap();
    let other = binding(HOST, &widget("1.0.0"), OTHER).unwrap();
    assert_eq!(one, again);
    // Always allow on one artifact never covers other bytes under the same
    // name and version.
    assert_ne!(one.key, other.key);
    assert_ne!(one.key, binding(HOST, &widget("1.0.1"), BYTES).unwrap().key);
}

#[test]
fn another_host_keeps_the_key_and_changes_the_digest() {
    let here = binding(HOST, &widget("1.0.0"), BYTES).unwrap();
    let there = binding("mirror.example.test", &widget("1.0.0"), BYTES).unwrap();
    assert_eq!(here.key, there.key);
    assert_ne!(here.digest, there.digest);
}

#[test]
fn the_ecosystem_is_part_of_the_key() {
    let npm = binding(HOST, &widget("1.0.0"), BYTES).unwrap();
    let python = Artifact {
        ecosystem: Ecosystem::PyPi,
        ..widget("1.0.0")
    };
    assert_ne!(npm.key, binding(HOST, &python, BYTES).unwrap().key);
}

#[test]
fn the_review_is_held_and_names_the_package_and_why() {
    let effect = held(
        "session-1",
        HOST,
        &widget("1.0.0"),
        BYTES,
        &HoldReason::Young,
    )
    .unwrap();
    assert_eq!(effect.kind, EffectReviewKindV1::Held);
    assert_eq!(effect.tier, EffectTier::HeldCrossing);
    let preview = serde_json::to_string(&effect.preview).unwrap();
    assert!(preview.contains("npm example-widget@1.0.0"));
    assert!(preview.contains("minimum age"));
    assert!(preview.contains("install"));
    assert!(preview.contains(HOST));
}
