use super::*;
use crate::{EffectPolicyRuleV1, EffectPolicySchemaVersion, EffectPolicySource, Sha256Hex};

const TARGET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn rule(id: &str, classes: &[&str], outcome: EffectPolicyOutcome) -> EffectPolicyRuleV1 {
    EffectPolicyRuleV1 {
        id: id.to_owned(),
        classes: classes.iter().map(|c| (*c).to_owned()).collect(),
        target_digests: None,
        outcome,
    }
}

fn policy(source: EffectPolicySource, rules: Vec<EffectPolicyRuleV1>) -> EffectPolicyV1 {
    EffectPolicyV1 {
        schema_version: EffectPolicySchemaVersion::V1,
        id: "example.policy".to_owned(),
        source,
        rules,
    }
}

fn compile(policies: &[EffectPolicyV1]) -> Result<EffectPolicySet, EffectPolicyError> {
    EffectPolicySet::compile(EffectRegistry::built_in(), policies)
}

fn outcome(set: &EffectPolicySet, class: &str, target: Option<&str>) -> EffectPolicyOutcome {
    let registry = EffectRegistry::built_in();
    set.outcome(registry, class, registry.tier(class), target)
}

#[test]
fn no_policy_leaves_every_class_at_its_tier_default() {
    let set = compile(&[]).expect("empty");
    assert!(set.is_empty());
    for class in EffectRegistry::built_in().classes() {
        assert_eq!(
            outcome(&set, class.id.as_str(), None),
            EffectPolicyOutcome::default_for(class.tier),
            "{}",
            class.id.as_str()
        );
    }
}

#[test]
fn a_rule_may_tighten_any_class() {
    let set = compile(&[policy(
        EffectPolicySource::Local,
        vec![
            rule(
                "deny-reads",
                &["web.read.bounded"],
                EffectPolicyOutcome::Denied,
            ),
            rule("hold-pushes", &["git.push.*"], EffectPolicyOutcome::Held),
        ],
    )])
    .expect("tightening compiles");
    assert_eq!(
        outcome(&set, "web.read.bounded", None),
        EffectPolicyOutcome::Denied
    );
    assert_eq!(
        outcome(&set, "git.push.routine", None),
        EffectPolicyOutcome::Held
    );
    // The prefix holds; it does not lower the class that is denied.
    assert_eq!(
        outcome(&set, "git.push.known-secret", None),
        EffectPolicyOutcome::Denied
    );
    assert_eq!(
        outcome(&set, "git.fetch.pinned", None),
        EffectPolicyOutcome::Silent
    );
}

#[test]
fn only_a_relaxable_class_relaxes() {
    let set = compile(&[policy(
        EffectPolicySource::Organization,
        vec![rule(
            "tools",
            &["mcp.tool.held"],
            EffectPolicyOutcome::Notify,
        )],
    )])
    .expect("relaxable class");
    assert_eq!(
        outcome(&set, "mcp.tool.held", None),
        EffectPolicyOutcome::Notify
    );

    for fixed in [
        "git.push.tag",
        "git.push.protected",
        "git.push.known-secret",
        "unknown",
        "payment.pay.held",
    ] {
        let refused = compile(&[policy(
            EffectPolicySource::Organization,
            vec![rule("relax", &[fixed], EffectPolicyOutcome::Silent)],
        )]);
        assert!(
            matches!(refused, Err(EffectPolicyError::Relaxes { .. })),
            "{fixed} must not relax"
        );
    }
}

#[test]
fn a_prefix_relaxes_only_the_relaxable_classes_under_it() {
    let set = compile(&[policy(
        EffectPolicySource::Organization,
        vec![rule("cloud", &["cloud.*"], EffectPolicyOutcome::Silent)],
    )])
    .expect("prefix compiles");
    assert_eq!(
        outcome(&set, "cloud.draft.held", None),
        EffectPolicyOutcome::Silent
    );
    assert_eq!(
        outcome(&set, "cloud.delete.held", None),
        EffectPolicyOutcome::Held
    );
    assert_eq!(
        outcome(&set, "cloud.admin.held", None),
        EffectPolicyOutcome::Held
    );
}

#[test]
fn a_rule_at_or_above_the_default_wins_over_a_relaxation() {
    // The organization pins tool calls to held by naming the default; a local
    // relaxation then has no effect, whichever document comes first.
    let organization = policy(
        EffectPolicySource::Organization,
        vec![rule("tools", &["mcp.tool.held"], EffectPolicyOutcome::Held)],
    );
    let local = policy(
        EffectPolicySource::Local,
        vec![rule(
            "tools",
            &["mcp.tool.held"],
            EffectPolicyOutcome::Silent,
        )],
    );
    for order in [[organization.clone(), local.clone()], [local, organization]] {
        let set = compile(&order).expect("compiles");
        assert_eq!(
            outcome(&set, "mcp.tool.held", None),
            EffectPolicyOutcome::Held
        );
    }
}

#[test]
fn a_raised_tier_is_never_relaxed() {
    let set = compile(&[policy(
        EffectPolicySource::Local,
        vec![rule(
            "drafts",
            &["cloud.draft.held"],
            EffectPolicyOutcome::Silent,
        )],
    )])
    .expect("compiles");
    let registry = EffectRegistry::built_in();
    // The broker denies a held effect on a destination nobody pinned.
    assert_eq!(
        set.tier(registry, "cloud.draft.held", EffectTier::Denied, None),
        EffectTier::Denied
    );
    assert_eq!(
        set.tier(registry, "cloud.draft.held", EffectTier::HeldCrossing, None),
        EffectTier::RoutineCrossing
    );
}

#[test]
fn a_target_rule_matches_only_its_targets() {
    let mut targeted = rule(
        "one-remote",
        &["git.push.routine"],
        EffectPolicyOutcome::Held,
    );
    targeted.target_digests = Some(vec![Sha256Hex::try_from(TARGET.to_owned()).expect("digest")]);
    let set = compile(&[policy(EffectPolicySource::Local, vec![targeted])]).expect("compiles");
    assert_eq!(
        outcome(&set, "git.push.routine", Some(TARGET)),
        EffectPolicyOutcome::Held
    );
    assert_eq!(
        outcome(&set, "git.push.routine", Some(OTHER)),
        EffectPolicyOutcome::Silent
    );
    assert_eq!(
        outcome(&set, "git.push.routine", None),
        EffectPolicyOutcome::Silent
    );
}

#[test]
fn a_selector_that_names_no_class_does_not_compile() {
    for selector in ["git.push.rotuine", "nothing.*"] {
        let refused = compile(&[policy(
            EffectPolicySource::Local,
            vec![rule("typo", &[selector], EffectPolicyOutcome::Held)],
        )]);
        assert!(
            matches!(refused, Err(EffectPolicyError::UnknownSelector { .. })),
            "{selector}"
        );
    }
}

#[test]
fn selectors_match_whole_segments() {
    assert!(selects("git.push.*", "git.push.tag"));
    assert!(!selects("git.push.*", "git.push"));
    assert!(!selects("git.pu.*", "git.push.tag"));
    assert!(selects("git.*", "git.push.tag"));
    assert!(selects("unknown", "unknown"));
}

#[test]
fn the_relaxable_table_leaves_denied_and_unknown_fixed() {
    for class in EffectRegistry::built_in().classes() {
        if class.relaxable {
            assert_eq!(
                class.tier,
                EffectTier::HeldCrossing,
                "{}",
                class.id.as_str()
            );
        }
    }
    assert!(EffectRegistry::built_in()
        .classes()
        .any(|class| class.relaxable));
}

#[test]
fn the_strict_preset_compiles_and_only_tightens() {
    let preset = strict_preset();
    assert_eq!(preset.source, EffectPolicySource::BuiltIn);
    let set = compile(std::slice::from_ref(preset)).expect("preset compiles");
    let registry = EffectRegistry::built_in();
    for class in registry.classes() {
        let id = class.id.as_str();
        assert!(
            outcome(&set, id, None) >= EffectPolicyOutcome::default_for(class.tier),
            "{id}"
        );
    }
    assert_eq!(
        outcome(&set, "web.read.bounded", None),
        EffectPolicyOutcome::Denied
    );
    assert_eq!(
        outcome(&set, "code-host.api.write", None),
        EffectPolicyOutcome::Held
    );
}

#[test]
fn an_unattended_host_keeps_held_classes_held_whatever_the_file_says() {
    let mut scoped = rule("scoped", &["mcp.tool.held"], EffectPolicyOutcome::Silent);
    scoped.target_digests = Some(vec![Sha256Hex::try_from(TARGET.to_owned()).unwrap()]);
    let set = compile(&[
        policy(
            EffectPolicySource::Local,
            vec![rule(
                "tools",
                &["mcp.tool.held"],
                EffectPolicyOutcome::Notify,
            )],
        ),
        policy(EffectPolicySource::Organization, vec![scoped]),
        policy(
            EffectPolicySource::Local,
            vec![rule(
                "deny-reads",
                &["web.read.bounded"],
                EffectPolicyOutcome::Denied,
            )],
        ),
    ])
    .expect("compiles");
    assert_eq!(
        outcome(&set, "mcp.tool.held", Some(TARGET)),
        EffectPolicyOutcome::Silent
    );

    // No rule here is signed, so on an unattended host none releases a held
    // class, not even an organization rule that names its targets.
    let unattended = set.unattended();
    for target in [None, Some(TARGET), Some(OTHER)] {
        assert_eq!(
            outcome(&unattended, "mcp.tool.held", target),
            EffectPolicyOutcome::Held
        );
    }
    // Tightening still applies there.
    assert_eq!(
        outcome(&unattended, "web.read.bounded", None),
        EffectPolicyOutcome::Denied
    );
}
