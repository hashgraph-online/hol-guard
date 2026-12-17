//! The effect policy through the broker (GSB-T160, GSB-T164): a rule that
//! denies a class refuses the request, and one policy gives the same
//! verdicts whichever harness opened the session.

mod rig;

use std::collections::BTreeSet;
use std::io::Write;
use std::sync::Arc;

use guard_contracts::{
    EffectPolicyOutcome, EffectPolicyRuleV1, EffectPolicySchemaVersion, EffectPolicySource,
    EffectPolicyV1,
};
use guard_egress_broker::effect_policy_file::{self, EffectPolicies};
use guard_egress_broker::gate::{self, Gate};
use guard_egress_broker::{Config, EffectRelease, HeldEffect, Profile, Release};
use rig::*;

fn deny_web_reads() -> EffectPolicies {
    EffectPolicies::new(vec![EffectPolicyV1 {
        schema_version: EffectPolicySchemaVersion::V1,
        id: "local.no-web-reads".to_owned(),
        source: EffectPolicySource::Local,
        rules: vec![EffectPolicyRuleV1 {
            id: "deny-web-reads".to_owned(),
            classes: vec!["web.read.bounded".to_owned()],
            target_digests: None,
            outcome: EffectPolicyOutcome::Denied,
        }],
    }])
}

/// The status and refusal code of one bounded read to the unknown host.
fn read_once(rig: &Rig, session: &guard_egress_broker::Session) -> (u16, String) {
    let (status, _, stream) = connect_to(rig, session, &format!("{UNKNOWN}:443"));
    assert_eq!(status, 200);
    let mut tls = box_tls(rig, stream, UNKNOWN);
    write!(tls, "GET /guide HTTP/1.1\r\nHost: {UNKNOWN}\r\n\r\n").unwrap();
    let (status, refusal, _) = read_response(&mut tls);
    (status, refusal)
}

#[test]
fn a_policy_that_denies_a_class_refuses_its_requests() {
    let rig = rig(Config::default());
    let open = rig.session(Profile::Standard, 4096);
    assert_eq!(read_once(&rig, &open).0, 200);

    let home = tempfile::tempdir().unwrap();
    effect_policy_file::write(home.path(), &deny_web_reads()).unwrap();
    let mut context = rig.context(Profile::Standard, &[]);
    context.effect_policy = Arc::new(effect_policy_file::load(home.path()).unwrap());
    let governed = rig.session_with(context, 4096);
    assert_eq!(
        read_once(&rig, &governed),
        (403, "broker_unpinned_effect".to_owned())
    );
}

/// An Always allow answer saved for every held effect.
#[derive(Debug)]
struct AlwaysAllow;

impl EffectRelease for AlwaysAllow {
    fn release(&self, _effect: &HeldEffect) -> Release {
        Release::Always
    }

    fn ask(&self, _effect: &HeldEffect) {}
}

#[test]
fn a_saved_answer_never_overrides_a_class_the_policy_denies() {
    let rig = rig(Config::default());
    let home = tempfile::tempdir().unwrap();
    effect_policy_file::write(home.path(), &deny_web_reads()).unwrap();
    let mut context = rig.context(Profile::Standard, &[]);
    context.effect_policy = Arc::new(effect_policy_file::load(home.path()).unwrap());
    context.release = Some(Arc::new(AlwaysAllow));
    let governed = rig.session_with(context, 4096);
    assert_eq!(
        read_once(&rig, &governed),
        (403, "broker_unpinned_effect".to_owned())
    );
}

#[test]
fn one_policy_gives_the_same_verdicts_on_every_harness() {
    let home = tempfile::tempdir().unwrap();
    let harnesses: BTreeSet<String> = ["claude-code", "codex", "cursor"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let stored = Gate::new(harnesses.clone(), Profile::Standard, BTreeSet::new()).unwrap();
    gate::write(home.path(), &stored).unwrap();
    effect_policy_file::write(home.path(), &deny_web_reads()).unwrap();

    let rig = rig(Config::default());
    let mut verdicts = Vec::new();
    for harness in &harnesses {
        // What a session takes from the harness is what the gate gives it;
        // the policy has no harness to select.
        let (profile, _) = gate::enabled(home.path(), harness).expect("broker on");
        let mut context = rig.context(profile, &[]);
        context.effect_policy =
            Arc::new(effect_policy_file::load_for(home.path(), profile).unwrap());
        let session = rig.session_with(context, 4096);
        verdicts.push(read_once(&rig, &session));
    }
    assert_eq!(verdicts.len(), 3);
    assert!(verdicts.iter().all(|v| *v == verdicts[0]), "{verdicts:?}");
    assert_eq!(verdicts[0].0, 403);
}
