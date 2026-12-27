use super::*;
use guard_contracts::{
    EffectPolicyOutcome, EffectPolicyRuleV1, EffectPolicySchemaVersion, EffectPolicySource,
    EffectTier,
};

fn policy(class: &str, outcome: EffectPolicyOutcome) -> EffectPolicyV1 {
    EffectPolicyV1 {
        schema_version: EffectPolicySchemaVersion::V1,
        id: "local.example".to_owned(),
        source: EffectPolicySource::Local,
        rules: vec![EffectPolicyRuleV1 {
            id: "one".to_owned(),
            classes: vec![class.to_owned()],
            target_digests: None,
            outcome,
        }],
    }
}

fn web_read_tier(set: &EffectPolicySet) -> EffectTier {
    set.tier(
        EffectRegistry::built_in(),
        "web.read.bounded",
        EffectTier::RoutineCrossing,
        None,
    )
}

#[test]
fn no_file_means_no_rules() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(load(home.path()), Ok(EffectPolicySet::default()));
}

#[test]
fn a_stored_policy_round_trips() {
    let home = tempfile::tempdir().unwrap();
    let stored = EffectPolicies::new(vec![policy(
        "web.read.bounded",
        EffectPolicyOutcome::Denied,
    )]);
    write(home.path(), &stored).unwrap();
    let set = load(home.path()).expect("loads");
    assert_eq!(web_read_tier(&set), EffectTier::Denied);
    clear(home.path()).unwrap();
    clear(home.path()).unwrap();
    assert_eq!(load(home.path()), Ok(EffectPolicySet::default()));
}

#[test]
fn a_policy_that_relaxes_a_fixed_class_is_refused_and_the_stored_one_kept() {
    let home = tempfile::tempdir().unwrap();
    let kept = EffectPolicies::new(vec![policy(
        "web.read.bounded",
        EffectPolicyOutcome::Denied,
    )]);
    write(home.path(), &kept).unwrap();
    let widening = EffectPolicies::new(vec![policy(
        "git.push.protected",
        EffectPolicyOutcome::Silent,
    )]);
    let error = write(home.path(), &widening).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        web_read_tier(&load(home.path()).unwrap()),
        EffectTier::Denied
    );
}

#[test]
fn a_damaged_file_does_not_load() {
    let home = tempfile::tempdir().unwrap();
    let path = effect_policy_path(home.path());
    for text in [
        "not json",
        r#"{"schema": "guard.effect-policies.v1", "policies": [], "extra": 1}"#,
        r#"{"schema": "guard.other.v1", "policies": []}"#,
    ] {
        write_private(&path, text.as_bytes());
        assert!(load(home.path()).is_err(), "{text}");
    }
    // A file another program wrote that relaxes a fixed class.
    let widening = EffectPolicies::new(vec![policy("unknown", EffectPolicyOutcome::Silent)]);
    write_private(&path, &serde_json::to_vec(&widening).unwrap());
    assert_eq!(load(home.path()), Err("effect_policy_relaxes_fixed_class"));
}

/// Write `bytes` as an owner-only file, so the load reaches the check a
/// test means instead of refusing a file the umask left shared.
fn write_private(path: &std::path::Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn a_linked_or_shared_file_does_not_load() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let stored = EffectPolicies::new(vec![]);
    let elsewhere = home.path().join("elsewhere.json");
    std::fs::write(&elsewhere, serde_json::to_vec(&stored).unwrap()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, effect_policy_path(home.path())).unwrap();
    assert!(load(home.path()).is_err());

    std::fs::remove_file(effect_policy_path(home.path())).unwrap();
    write(home.path(), &stored).unwrap();
    let path = effect_policy_path(home.path());
    assert!(load(home.path()).is_ok());
    for shared in [0o666, 0o644, 0o640, 0o604] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(shared)).unwrap();
        assert!(load(home.path()).is_err(), "{shared:o}");
    }
}

#[test]
fn the_strict_profile_adds_the_preset_and_standard_does_not() {
    let home = tempfile::tempdir().unwrap();
    let standard = load_for(home.path(), crate::Profile::Standard).unwrap();
    let strict = load_for(home.path(), crate::Profile::Strict).unwrap();
    assert!(standard.is_empty());
    assert_eq!(web_read_tier(&standard), EffectTier::RoutineCrossing);
    assert_eq!(web_read_tier(&strict), EffectTier::Denied);
}

#[test]
fn a_stored_rule_releases_no_held_class_on_an_unattended_host() {
    let home = tempfile::tempdir().unwrap();
    let stored = EffectPolicies::new(vec![policy("mcp.tool.held", EffectPolicyOutcome::Silent)]);
    write(home.path(), &stored).unwrap();
    let tier = |unattended| {
        load_on(home.path(), crate::Profile::Standard, unattended)
            .unwrap()
            .tier(
                EffectRegistry::built_in(),
                "mcp.tool.held",
                EffectTier::HeldCrossing,
                None,
            )
    };
    assert_eq!(tier(false), EffectTier::RoutineCrossing);
    assert_eq!(tier(true), EffectTier::HeldCrossing);
}
