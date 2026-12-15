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
    assert!(pattern_matches("release/**/x", "refs/heads/release/a/b/x"));
    assert!(!pattern_matches("release/*/x", "refs/heads/release/a/b/x"));
    assert!(pattern_matches("**", ""));
    assert!(!pattern_matches("a", ""));
}

#[test]
fn a_full_ref_pattern_and_a_bare_branch_pattern_mean_the_same_branch() {
    // The classifier passes the bare branch; policy may spell either way.
    assert!(pattern_matches("refs/heads/release/*", "release/next"));
    assert!(pattern_matches("release/*", "release/next"));
    assert!(pattern_matches("release/*", "refs/heads/release/next"));
    assert!(!pattern_matches("refs/heads/release/*", "main"));
}

#[test]
fn many_wildcards_with_a_late_mismatch_finish_quickly() {
    let pattern = "*a".repeat(60) + "b";
    let name = "a".repeat(200);
    let started = std::time::Instant::now();
    assert!(!pattern_matches(&pattern, &name));
    assert!(!pattern_matches(&"**a".repeat(60), &"a".repeat(59)));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
}

#[test]
fn a_name_past_the_matched_length_is_held() {
    assert!(pattern_matches("main", &"x".repeat(5000)));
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
fn tree_entries_name_credential_files_whatever_blob_they_point_at() {
    let mut tree = Vec::new();
    for (mode, name) in [
        ("100644", "README.md"),
        ("100644", ".NETRC"),
        ("40000", "src"),
    ] {
        tree.extend_from_slice(format!("{mode} {name}\0").as_bytes());
        tree.extend_from_slice(&[7u8; 20]);
    }
    let names: Vec<&[u8]> = tree_names(&tree, 20).collect();
    assert_eq!(names, [&b"README.md"[..], &b".NETRC"[..], &b"src"[..]]);
    assert!(names.iter().any(|name| credential_file(name)));
    assert!(!credential_file(b"README.md"));
    // A truncated entry ends the walk without reading past the body.
    assert_eq!(tree_names(&tree[..tree.len() - 3], 20).count(), 2);
    assert_eq!(tree_names(b"100644 no-terminator", 20).count(), 0);
}

#[test]
fn workflow_paths_cover_the_common_ci_directories() {
    assert!(WORKFLOW_PATHS.contains(&".github/workflows"));
    assert!(WORKFLOW_PATHS.iter().any(|p| p.starts_with(".gitlab")));
}
