use super::*;
use guard_contracts::{EffectPolicyRuleV1, EffectPolicySchemaVersion, EffectPolicySource};
use guard_egress_broker::effect_policy_file::{write, EffectPolicies, EFFECT_POLICY_FILE};

fn rule(
    id: &str,
    class: &str,
    outcome: EffectPolicyOutcome,
    targets: Option<usize>,
) -> EffectPolicyRuleV1 {
    EffectPolicyRuleV1 {
        id: id.to_owned(),
        classes: vec![class.to_owned()],
        target_digests: targets.map(|targets| {
            (0..targets)
                .map(|n| format!("{n:064x}").try_into().unwrap())
                .collect()
        }),
        outcome,
    }
}

fn stored(rules: Vec<EffectPolicyRuleV1>) -> EffectPolicies {
    EffectPolicies::new(vec![EffectPolicyV1 {
        schema_version: EffectPolicySchemaVersion::V1,
        id: "local.example".to_owned(),
        source: EffectPolicySource::Local,
        rules,
    }])
}

fn class<'a>(view: &'a Value, id: &str) -> &'a Value {
    view["classes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|class| class["class"] == id)
        .unwrap_or_else(|| panic!("{id} listed"))
}

#[test]
fn no_file_shows_every_class_at_its_default() {
    let home = tempfile::tempdir().unwrap();
    let view = view(home.path());
    assert_eq!(view["schema"], SCHEMA);
    assert_eq!(view["state"], "none");
    assert_eq!(view["policies"], json!([]));
    let push = class(&view, "git.push.routine");
    assert_eq!(push["default"], "silent");
    assert_eq!(push["outcome"], "silent");
    assert!(view["strict_preset"]["rules"].as_array().is_some());
    assert!(render(&view).starts_with("No effect policy is stored"));
}

#[test]
fn a_stored_rule_shows_what_it_selects_and_counts_targets_without_naming_them() {
    let home = tempfile::tempdir().unwrap();
    write(
        home.path(),
        &stored(vec![
            rule(
                "hold-pushes",
                "git.push.routine",
                EffectPolicyOutcome::Held,
                None,
            ),
            rule(
                "quiet-drafts",
                "cloud.draft.held",
                EffectPolicyOutcome::Silent,
                Some(2),
            ),
            rule("inactive", "cloud.*", EffectPolicyOutcome::Denied, Some(0)),
        ]),
    )
    .unwrap();
    let view = view(home.path());
    assert_eq!(view["state"], "loaded");
    let rules = &view["policies"][0]["rules"];
    assert_eq!(rules[0]["selects"], json!(["git.push.routine"]));
    assert_eq!(rules[0]["targets"], Value::Null);
    assert_eq!(rules[1]["targets"], 2);
    assert_eq!(rules[2]["targets"], 0);
    assert!(rules[2]["selects"].as_array().unwrap().len() > 1);
    assert_eq!(view["policies"][0]["source"], "local");
    assert!(!view.to_string().contains(&format!("{:064x}", 1)));
    assert_eq!(class(&view, "git.push.routine")["outcome"], "held");
    // A rule naming targets does not change an effect without one.
    assert_eq!(class(&view, "cloud.draft.held")["outcome"], "held");
    let text = render(&view);
    assert!(text.contains("rule hold-pushes: git.push.routine -> held (any target)"));
    assert!(text.contains("rule quiet-drafts: cloud.draft.held -> silent (2 named targets)"));
    assert!(text.contains("rule inactive: cloud.* [selects cloud."));
    assert!(text.contains("-> denied (no target: the rule never applies)"));
    assert!(text.contains("  git.push.routine: silent, fixed, held, "));
    assert!(text.contains("  (changed)\n"));
    assert!(text.contains("  cloud.draft.held: held, relaxable, held, "));
}

#[test]
fn a_file_that_does_not_load_gives_no_class_an_outcome() {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join(EFFECT_POLICY_FILE);
    std::fs::write(&path, b"{not json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let view = view(home.path());
    assert_eq!(view["state"], "invalid");
    assert_eq!(view["error"], "effect_policy_file_malformed");
    assert_eq!(class(&view, "git.push.routine")["outcome"], Value::Null);
    let text = render(&view);
    assert!(text.contains("does not load (effect_policy_file_malformed)"));
    assert!(text.contains("No new sandbox network session can open"));
}
