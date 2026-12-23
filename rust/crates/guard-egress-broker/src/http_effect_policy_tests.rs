//! The effect policy over a request two classes name (GSB-T160).

use super::*;
use guard_contracts::{
    EffectPolicyOutcome, EffectPolicyRuleV1, EffectPolicySchemaVersion, EffectPolicySource,
    EffectPolicyV1,
};

fn policy(class: &str, outcome: EffectPolicyOutcome) -> EffectPolicySet {
    let document = EffectPolicyV1 {
        schema_version: EffectPolicySchemaVersion::V1,
        id: "local.test".to_owned(),
        source: EffectPolicySource::Local,
        rules: vec![EffectPolicyRuleV1 {
            id: "rule".to_owned(),
            classes: vec![class.to_owned()],
            target_digests: None,
            outcome,
        }],
    };
    EffectPolicySet::compile(EffectRegistry::built_in(), &[document]).unwrap()
}

/// A lent note on an item: the code-host family names a write, and the
/// pack names a reversible cloud write.
fn note() -> Classified {
    credential(
        &catalog(),
        &request(
            CredentialFamilyV1::CodeHostApi,
            Use::Lend,
            "api.example-code.test",
            "POST",
            "/repos/o/r/items/3/notes",
            b"{}",
        ),
    )
}

fn pinned(policy: &EffectPolicySet, effect: Classified) -> Classified {
    governed(policy, effect, Crossing::Pinned { credential: true }, None)
}

#[test]
fn a_rule_on_either_class_that_named_a_request_applies() {
    let effect = note();
    assert!(effect.passes());
    assert_eq!(
        (effect.id, effect.also),
        ("code-host.api.write", Some("cloud.write.reversible"))
    );
    for class in ["cloud.write.reversible", "code-host.api.write"] {
        let held = pinned(&policy(class, EffectPolicyOutcome::Held), effect);
        assert_eq!(held.tier, EffectTier::HeldCrossing, "{class}");
        assert_eq!(held.id, class);
    }
    let unruled = pinned(&EffectPolicySet::default(), effect);
    assert!(unruled.passes());
}

#[test]
fn a_rule_on_any_pack_action_sharing_the_target_applies() {
    // Two actions share one target; the pack keeps the stricter delete, and
    // a rule that denies the update still reads the request.
    let packs = PackCatalog::new(&[
        route(
            "docs.example-cloud.test",
            "POST",
            "/v1/documents/{id}:batchUpdate",
            ActionClassV2::Update,
            false,
        ),
        route(
            "docs.example-cloud.test",
            "POST",
            "/v1/documents/{id}:batchUpdate",
            ActionClassV2::Delete,
            false,
        ),
    ]);
    let request = request(
        CredentialFamilyV1::GitHttps,
        Use::Pass,
        "docs.example-cloud.test",
        "POST",
        "/v1/documents/d1:batchUpdate",
        b"{}",
    );
    let unruled = credential_under(&EffectPolicySet::default(), &packs, &request, None);
    assert_eq!(unruled.tier, EffectTier::HeldCrossing);
    let denied = policy("cloud.update.held", EffectPolicyOutcome::Denied);
    let result = credential_under(&denied, &packs, &request, None);
    assert_eq!(
        (result.id, result.tier),
        ("cloud.update.held", EffectTier::Denied)
    );
}
