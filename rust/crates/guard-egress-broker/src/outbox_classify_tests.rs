use super::*;

#[test]
fn protected_patterns_match_within_and_across_segments() {
    assert!(pattern_matches("refs/heads/main", "refs/heads/main"));
    assert!(pattern_matches(
        "refs/heads/release/*",
        "refs/heads/release/next"
    ));
    assert!(!pattern_matches(
        "refs/heads/release/*",
        "refs/heads/release/a/b"
    ));
    assert!(pattern_matches(
        "refs/heads/release/**",
        "refs/heads/release/a/b"
    ));
    assert!(pattern_matches("refs/heads/*", "refs/heads/main"));
    assert!(!pattern_matches("refs/heads/main", "refs/heads/main2"));
    assert!(!pattern_matches(&"*".repeat(300), "refs/heads/main"));
}

#[test]
fn class_ids_are_distinct_effect_classes() {
    let all = [
        PushClass::Routine,
        PushClass::Unknown,
        PushClass::SecretLiteral,
        PushClass::CredentialFile,
        PushClass::WorkflowChange,
        PushClass::Force,
        PushClass::Protected,
        PushClass::Tag,
        PushClass::DeleteRef,
        PushClass::ForeignRemote,
        PushClass::KnownSecret,
    ];
    let ids: std::collections::BTreeSet<_> = all.iter().map(|c| c.id()).collect();
    assert_eq!(ids.len(), all.len());
    for class in all {
        assert!(
            guard_contracts::EffectClassId::try_from(class.id().to_owned()).is_ok(),
            "{}",
            class.id()
        );
        assert_eq!(class.blocked(), class == PushClass::KnownSecret);
        assert_eq!(class.conditions().is_empty(), class != PushClass::Routine);
    }
}

#[test]
fn the_strictest_class_wins() {
    assert!(PushClass::KnownSecret > PushClass::ForeignRemote);
    assert!(PushClass::Force > PushClass::WorkflowChange);
    assert!(PushClass::Unknown > PushClass::Routine);
}

#[test]
fn workflow_paths_cover_the_common_ci_directories() {
    assert!(WORKFLOW_PATHS.contains(&".github/workflows"));
    assert!(WORKFLOW_PATHS.iter().any(|p| p.starts_with(".gitlab")));
}
