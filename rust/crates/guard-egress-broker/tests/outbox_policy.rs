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

/// A policy that denies every push of `class`, whatever its target.
fn deny_class(class: &str) -> Arc<EffectPolicySet> {
    let policy = EffectPolicyV1 {
        schema_version: EffectPolicySchemaVersion::V1,
        id: "local.deny-class".to_owned(),
        source: EffectPolicySource::Local,
        rules: vec![EffectPolicyRuleV1 {
            id: "deny".to_owned(),
            classes: vec![class.to_owned()],
            target_digests: None,
            outcome: EffectPolicyOutcome::Denied,
        }],
    };
    Arc::new(EffectPolicySet::compile(EffectRegistry::built_in(), &[policy]).unwrap())
}

/// A clean tag push reaches no routine class, so a rule denying routine
/// pushes leaves it held for a person rather than refused.
#[test]
fn a_rule_on_routine_pushes_leaves_a_clean_tag_push_held() {
    let fixture = Fixture::governed(None, |_| deny_class("git.push.routine"));
    ok(&git_in(&fixture.work, &fixture.home, &["tag", "v1"]));
    let output = fixture.boxed(&["push", "-q", "origin", "v1"]);
    let text = stderr(&output);
    assert!(!output.status.success(), "tag push went through: {text}");
    assert!(
        text.contains("held by Guard for approval (git.push.tag"),
        "{text}"
    );
    assert!(fixture.remote_ref("refs/tags/v1").is_none());
}

/// A protected branch push that also changes a workflow file reaches both
/// classes, so a rule denying workflow changes refuses it.
#[test]
fn a_rule_on_workflow_changes_applies_to_a_protected_branch_push() {
    let fixture = Fixture::governed(None, |_| deny_class("git.push.workflow-change"));
    ok(&git_in(
        &fixture.work,
        &fixture.home,
        &["checkout", "-q", "-b", "release/one"],
    ));
    fixture.commit(".github/workflows/ci.yml", "on: push\n");
    let output = fixture.boxed(&["push", "-q", "origin", "release/one"]);
    let text = stderr(&output);
    assert!(!output.status.success(), "push was not refused: {text}");
    assert!(text.contains("blocked by Guard ("), "{text}");
    assert!(fixture.remote_ref("release/one").is_none());
}
