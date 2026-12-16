//! The effect policy on pushes (GSB-T160): a rule scoped to target digests
//! selects the pushes whose remote and refs it names, and no others.

mod outbox_kit;
mod rig;

use std::sync::Arc;

use guard_contracts::{
    EffectPolicyOutcome, EffectPolicyRuleV1, EffectPolicySchemaVersion, EffectPolicySet,
    EffectPolicySource, EffectPolicyV1, EffectRegistry, Sha256Hex,
};
use outbox_kit::*;
use sha2::{Digest, Sha256};

/// A policy that denies routine pushes to `target` only.
fn deny_pushes_to(target: &str) -> Arc<EffectPolicySet> {
    let policy = EffectPolicyV1 {
        schema_version: EffectPolicySchemaVersion::V1,
        id: "local.frozen-branch".to_owned(),
        source: EffectPolicySource::Local,
        rules: vec![EffectPolicyRuleV1 {
            id: "freeze".to_owned(),
            classes: vec!["git.push.routine".to_owned()],
            target_digests: Some(vec![Sha256Hex::try_from(target.to_owned()).unwrap()]),
            outcome: EffectPolicyOutcome::Denied,
        }],
    };
    Arc::new(EffectPolicySet::compile(EffectRegistry::built_in(), &[policy]).unwrap())
}

/// The target digest of a push of `refs` to the fixture's remote.
fn push_target(remote_id: &str, refs: &[&str]) -> String {
    hex::encode(Sha256::digest(format!("{remote_id}\n{}", refs.join("\n"))))
}

#[test]
fn a_target_scoped_rule_denies_only_the_pushes_it_names() {
    let fixture = Fixture::governed(None, |remote| {
        deny_pushes_to(&push_target(remote, &["refs/heads/main"]))
    });
    let before = fixture.remote_ref("main");
    fixture.commit("src/app.txt", "change\n");
    let output = fixture.boxed(&["push", "-q", "origin", "main"]);
    let text = stderr(&output);
    assert!(!output.status.success(), "push was not refused: {text}");
    assert!(
        text.contains("blocked by Guard (git.push.routine"),
        "{text}"
    );
    assert_eq!(fixture.remote_ref("main"), before);

    // A branch the rule does not name stays routine.
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["checkout", "-q", "-b", "feature/item"],
    ));
    let new = fixture.commit("src/item.txt", "item\n");
    ok(&fixture.boxed(&["push", "-q", "origin", "feature/item"]));
    assert_eq!(
        fixture.remote_ref("feature/item").as_deref(),
        Some(new.as_str())
    );
}
