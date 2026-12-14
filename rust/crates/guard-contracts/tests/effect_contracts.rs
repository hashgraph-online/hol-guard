//! The typed effect contracts parse the same synthetic examples the JSON
//! schemas validate (`contracts/effects/examples`), refuse unknown fields and
//! keep the cross-field rules.

use guard_contracts::*;
use serde_json::{json, Value};

const CLASS: &str =
    include_str!("../../../../contracts/effects/examples/effect-class.v1.example.json");
const RECORD: &str =
    include_str!("../../../../contracts/effects/examples/effect-record.v1.example.json");
const POLICY: &str =
    include_str!("../../../../contracts/effects/examples/effect-policy.v1.example.json");
const PROFILE: &str =
    include_str!("../../../../contracts/effects/examples/harness-profile.v1.example.json");
const PATHS: &str =
    include_str!("../../../../contracts/effects/examples/path-classes.v1.example.json");
const KEY_VECTORS: &str =
    include_str!("../../../../contracts/effects/examples/effect-key-vectors.v1.json");

fn value(text: &str) -> Value {
    serde_json::from_str(text).expect("example json")
}

fn digest(fill: char) -> Sha256Hex {
    Sha256Hex::try_from(fill.to_string().repeat(64)).expect("digest")
}

fn class_id(text: &str) -> EffectClassId {
    EffectClassId::try_from(text.to_string()).expect("class id")
}

#[test]
fn examples_round_trip_through_the_typed_contracts() {
    let class: EffectClassV1 = serde_json::from_str(CLASS).expect("class");
    assert_eq!(class.check(), Ok(()));
    assert_eq!(serde_json::to_value(&class).expect("json"), value(CLASS));
    let record: EffectRecordV1 = serde_json::from_str(RECORD).expect("record");
    assert_eq!(record.check(), Ok(()));
    assert_eq!(serde_json::to_value(&record).expect("json"), value(RECORD));
    let policy: EffectPolicyV1 = serde_json::from_str(POLICY).expect("policy");
    assert_eq!(policy.check(), Ok(()));
    assert_eq!(serde_json::to_value(&policy).expect("json"), value(POLICY));
    let profile: HarnessProfileV1 = serde_json::from_str(PROFILE).expect("profile");
    assert!(profile.has_direct_delivery());
    assert_eq!(profile.check(), Ok(()));
    assert_eq!(
        serde_json::to_value(&profile).expect("json"),
        value(PROFILE)
    );
    let paths: PathClassesV1 = serde_json::from_str(PATHS).expect("paths");
    assert_eq!(paths.check(), Ok(()));
    assert_eq!(serde_json::to_value(&paths).expect("json"), value(PATHS));
}

#[test]
fn unknown_fields_and_versions_are_refused() {
    for (text, label) in [
        (CLASS, "class"),
        (RECORD, "record"),
        (POLICY, "policy"),
        (PROFILE, "profile"),
        (PATHS, "paths"),
    ] {
        let mut extra = value(text);
        extra["rawCommand"] = json!("synthetic");
        let mut version = value(text);
        version["schemaVersion"] = json!("guard.effect-class.v2");
        let parsed = match label {
            "class" => (
                serde_json::from_value::<EffectClassV1>(extra).is_err(),
                serde_json::from_value::<EffectClassV1>(version).is_err(),
            ),
            "record" => (
                serde_json::from_value::<EffectRecordV1>(extra).is_err(),
                serde_json::from_value::<EffectRecordV1>(version).is_err(),
            ),
            "policy" => (
                serde_json::from_value::<EffectPolicyV1>(extra).is_err(),
                serde_json::from_value::<EffectPolicyV1>(version).is_err(),
            ),
            "profile" => (
                serde_json::from_value::<HarnessProfileV1>(extra).is_err(),
                serde_json::from_value::<HarnessProfileV1>(version).is_err(),
            ),
            _ => (
                serde_json::from_value::<PathClassesV1>(extra).is_err(),
                serde_json::from_value::<PathClassesV1>(version).is_err(),
            ),
        };
        assert_eq!(parsed, (true, true), "{label}");
    }
}

#[test]
fn class_ids_follow_the_schema_pattern() {
    for good in [
        "unknown",
        "git.push.routine",
        "registry.publish",
        "cloud.action.write-prod.permanent",
    ] {
        assert!(EffectClassId::try_from(good.to_string()).is_ok(), "{good}");
    }
    for bad in [
        "",
        "git",
        "Git.push",
        "git..push",
        "a.b.c.d.e",
        "git.push.*",
        "1git.push",
        "git.push ",
    ] {
        assert!(EffectClassId::try_from(bad.to_string()).is_err(), "{bad}");
    }
    assert!(EffectClassId::unknown().is_unknown());
}

#[test]
fn selectors_match_whole_segments() {
    let force = class_id("git.push.force");
    assert!(force.selected_by("git.push.*"));
    assert!(force.selected_by("git.*"));
    assert!(force.selected_by("git.push.force"));
    assert!(!force.selected_by("git.pu.*"));
    assert!(!force.selected_by("git.push.force.*"));
    assert!(!class_id("git.pushy").selected_by("git.push.*"));
}

#[test]
fn digests_are_lower_case_sha256_hex() {
    assert!(Sha256Hex::try_from("A".repeat(64)).is_err());
    assert!(Sha256Hex::try_from("a".repeat(63)).is_err());
    assert!(Sha256Hex::try_from("g".repeat(64)).is_err());
    let mut record = value(RECORD);
    record["targetDigest"] = json!("origin main");
    assert!(serde_json::from_value::<EffectRecordV1>(record).is_err());
}

#[test]
fn effect_key_binds_class_target_credential_and_conditions() {
    let routine = class_id("git.push.routine");
    let key = compute_effect_key(
        &routine,
        &digest('a'),
        Some(&digest('b')),
        &["fast-forward", "pinned-remote"],
    )
    .expect("key");
    let reordered = compute_effect_key(
        &routine,
        &digest('a'),
        Some(&digest('b')),
        &["pinned-remote", "fast-forward", "pinned-remote"],
    )
    .expect("key");
    assert_eq!(
        key, reordered,
        "condition order and repeats do not change the key"
    );
    let variants = [
        compute_effect_key(
            &class_id("git.push.force"),
            &digest('a'),
            Some(&digest('b')),
            &["fast-forward", "pinned-remote"],
        ),
        compute_effect_key(
            &routine,
            &digest('c'),
            Some(&digest('b')),
            &["fast-forward", "pinned-remote"],
        ),
        compute_effect_key(
            &routine,
            &digest('a'),
            None,
            &["fast-forward", "pinned-remote"],
        ),
        compute_effect_key(
            &routine,
            &digest('a'),
            Some(&digest('b')),
            &["pinned-remote"],
        ),
    ];
    for variant in variants {
        assert_ne!(variant.expect("key"), key);
    }
    let once = compute_effect_digest(&key, &digest('d')).expect("digest");
    assert_ne!(once, key);
    assert_ne!(
        once,
        compute_effect_digest(&key, &digest('e')).expect("digest")
    );
    assert_eq!(
        once,
        compute_effect_digest(&key, &digest('d')).expect("digest")
    );
}

#[test]
fn effect_key_is_stable_across_releases() {
    let key = compute_effect_key(
        &class_id("git.push.routine"),
        &digest('a'),
        None,
        &["pinned-remote"],
    )
    .expect("key");
    let expected = {
        use sha2::{Digest, Sha256};
        let text = format!(
            "{{\"class\":\"git.push.routine\",\"conditions\":[\"pinned-remote\"],\"credential\":null,\"domain\":\"guard.effect-key.v1\",\"target\":\"{}\"}}",
            "a".repeat(64)
        );
        hex::encode(Sha256::digest(text.as_bytes()))
    };
    assert_eq!(key.as_str(), expected);
}

/// GSB-T110: the published vectors pin the canonical encoding, so another
/// implementation, or a later release, derives the same key and digest.
#[test]
fn effect_key_and_digest_match_the_published_vectors() {
    let vectors = value(KEY_VECTORS);
    assert_eq!(vectors["schema"], "guard.effect-key-vectors.v1");
    let vectors = vectors["vectors"].as_array().expect("vectors");
    assert!(vectors.len() >= 6);
    for vector in vectors {
        let name = vector["name"].as_str().expect("name");
        let hex = |field: &str| {
            Sha256Hex::try_from(vector[field].as_str().expect(field).to_owned()).expect(field)
        };
        let credential = vector["credential"]
            .as_str()
            .map(|text| Sha256Hex::try_from(text.to_owned()).expect("credential"));
        let conditions: Vec<&str> = vector["conditions"]
            .as_array()
            .expect("conditions")
            .iter()
            .map(|c| c.as_str().expect("condition"))
            .collect();
        let key = compute_effect_key(
            &class_id(vector["class"].as_str().expect("class")),
            &hex("target"),
            credential.as_ref(),
            &conditions,
        )
        .expect("key");
        assert_eq!(key, hex("key"), "{name}: key");
        let digest = compute_effect_digest(&key, &hex("payload")).expect("digest");
        assert_eq!(digest, hex("digest"), "{name}: digest");
    }
}

#[test]
fn tiers_order_from_least_to_most_strict() {
    assert!(EffectTier::Contained < EffectTier::RoutineCrossing);
    assert!(EffectTier::RoutineCrossing < EffectTier::HeldCrossing);
    assert!(EffectTier::HeldCrossing < EffectTier::Denied);
    assert!(EffectTier::contribution_may_set(
        EffectTier::RoutineCrossing,
        EffectTier::HeldCrossing
    ));
    assert!(!EffectTier::contribution_may_set(
        EffectTier::HeldCrossing,
        EffectTier::RoutineCrossing
    ));
    assert!(EffectTier::Contained.asks_nobody() && !EffectTier::HeldCrossing.asks_nobody());
    assert!(!EnforcementMode::Enforced.keeps_text_review());
    assert!(EnforcementMode::Advisory.keeps_text_review());
    assert!(EnforcementMode::HarnessContained.keeps_text_review());
}

#[test]
fn unknown_and_contained_class_rules_hold() {
    let mut unknown: EffectClassV1 = serde_json::from_str(CLASS).expect("class");
    unknown.id = EffectClassId::unknown();
    unknown.area = EffectArea::Unknown;
    unknown.tier = EffectTier::HeldCrossing;
    assert_eq!(unknown.check(), Ok(()));
    unknown.tier = EffectTier::RoutineCrossing;
    assert!(unknown.check().is_err());
    unknown.tier = EffectTier::Denied;
    unknown.relaxable = true;
    assert!(unknown.check().is_err());
    let mut contained: EffectClassV1 = serde_json::from_str(CLASS).expect("class");
    contained.tier = EffectTier::Contained;
    assert!(
        contained.check().is_err(),
        "a contained class cannot name a remote target"
    );
    contained.target = EffectTargetKind::WorkspacePath;
    assert_eq!(contained.check(), Ok(()));
}

#[test]
fn policy_may_tighten_anything_and_relax_only_relaxable_classes() {
    let mut class: EffectClassV1 = serde_json::from_str(CLASS).expect("class");
    class.tier = EffectTier::HeldCrossing;
    assert!(policy_outcome_permitted(
        &class,
        EffectPolicyOutcome::Denied
    ));
    assert!(policy_outcome_permitted(&class, EffectPolicyOutcome::Held));
    assert!(!policy_outcome_permitted(
        &class,
        EffectPolicyOutcome::Silent
    ));
    class.relaxable = true;
    assert!(policy_outcome_permitted(
        &class,
        EffectPolicyOutcome::Notify
    ));
    class.tier = EffectTier::Denied;
    assert!(
        !policy_outcome_permitted(&class, EffectPolicyOutcome::Held),
        "a denied tier never relaxes"
    );
    class.tier = EffectTier::HeldCrossing;
    class.id = EffectClassId::unknown();
    assert!(
        !policy_outcome_permitted(&class, EffectPolicyOutcome::Silent),
        "unknown never relaxes"
    );
}

#[test]
fn record_cross_field_rules_hold() {
    let base: EffectRecordV1 = serde_json::from_str(RECORD).expect("record");
    let mut unbound = base.clone();
    unbound.effect_digest = None;
    assert!(unbound.check().is_err());
    let mut released = base.clone();
    released.verdict = EffectVerdict::Released;
    assert!(
        released.check().is_err(),
        "release is an authorization of a held crossing"
    );
    released.kind = EffectRecordKind::Authorization;
    released.tier = EffectTier::HeldCrossing;
    assert_eq!(released.check(), Ok(()));
    let mut summary = base.clone();
    summary.kind = EffectRecordKind::ContainedSummary;
    summary.tier = EffectTier::Contained;
    summary.verdict = EffectVerdict::Contained;
    assert!(
        summary.check().is_err(),
        "a contained summary sends no bytes out"
    );
    summary.bytes_out = 0;
    summary.path_classes = Some(vec![PathClassId::Root]);
    assert_eq!(summary.check(), Ok(()));
    let mut first = base.clone();
    first.sequence = 0;
    assert!(
        first.check().is_err(),
        "the first record has no predecessor"
    );
    first.previous_record_digest = None;
    assert_eq!(first.check(), Ok(()));
    let mut orphan = base;
    orphan.previous_record_digest = None;
    assert!(orphan.check().is_err());
}

#[test]
fn protected_path_classes_are_denied_to_the_box() {
    for id in [
        PathClassId::Secret,
        PathClassId::HostTrigger,
        PathClassId::UserConfig,
        PathClassId::ShellProfile,
        PathClassId::LaunchItem,
        PathClassId::GuardState,
        PathClassId::OtherAppData,
        PathClassId::OutsideRoot,
    ] {
        assert_eq!(id.required_access(), BoxAccess::Denied);
    }
    let mut paths: PathClassesV1 = serde_json::from_str(PATHS).expect("paths");
    paths.classes[1].box_access = BoxAccess::ReadOnly;
    assert!(paths.check().is_err());
}

#[test]
fn receipt_reissue_alone_is_not_direct_delivery() {
    let mut profile: HarnessProfileV1 = serde_json::from_str(PROFILE).expect("profile");
    profile.delivery = vec![HarnessDelivery::ReceiptReissue];
    assert!(!profile.has_direct_delivery());
}
