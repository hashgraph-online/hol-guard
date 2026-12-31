use super::{
    remember, Failure, MESSAGE, NOT_RUN, SLOW_MESSAGE, TOO_LARGE_MESSAGE, UNDO_JOURNAL_HELD,
    UNDO_NEXT,
};

#[test]
fn a_folder_refusal_is_noted_and_says_a_retry_asks() {
    let root = std::env::temp_dir().join(format!("guard-refusal-{}", std::process::id()));
    let (workspace, guard) = (root.join("ws"), root.join("guard"));
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&guard).unwrap();
    let other = remember(
        Failure::new("workspace_contained_write_denied", "x"),
        &guard,
        &workspace,
    );
    assert_eq!(other.message, "x");
    for (reason, message) in [
        ("workspace_contained_link_check_budget", TOO_LARGE_MESSAGE),
        ("workspace_contained_link_check_slow", SLOW_MESSAGE),
        ("workspace_contained_multi_link_budget", MESSAGE),
    ] {
        let failure = remember(Failure::new(reason, "a search"), &guard, &workspace);
        assert_eq!(failure.message, message);
        assert!(guard.join("contained-box-refused-v1").is_dir());
        std::fs::remove_dir_all(guard.join("contained-box-refused-v1")).unwrap();
    }
    let unchecked = remember(super::super::unavailable("pin_check"), &guard, &workspace);
    assert_eq!(unchecked.message, MESSAGE);
    assert!(guard.join("contained-box-refused-v1").is_dir());
    std::fs::remove_dir_all(guard.join("contained-box-refused-v1")).unwrap();
    let hooks = "The workspace sandbox cannot keep this repository's gating Git hooks running.";
    let unserved = remember(
        Failure::new(super::SANDBOX_UNAVAILABLE, hooks),
        &guard,
        &workspace,
    );
    assert_eq!(unserved.message, MESSAGE);
    assert!(guard.join("contained-box-refused-v1").is_dir());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn an_undo_copy_that_stopped_the_run_is_noted_and_keeps_its_limit() {
    let root = std::env::temp_dir().join(format!("guard-undo-refusal-{}", std::process::id()));
    let (workspace, guard) = (root.join("ws"), root.join("guard"));
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&guard).unwrap();
    // A run that happened, or whose changes were not applied, is not noted.
    for message in [
        "The command ran, but Guard could not finish its undo record.",
        "Guard could not keep an undo copy of what this command changed.",
    ] {
        let kept = remember(Failure::new(UNDO_JOURNAL_HELD, message), &guard, &workspace);
        assert_eq!(kept.message, message);
        assert!(!guard.join("contained-box-refused-v1").exists());
    }
    let limit = format!("{NOT_RUN} The disk has too little free space for an undo copy.");
    let failure = remember(
        Failure::new(UNDO_JOURNAL_HELD, limit.clone()),
        &guard,
        &workspace,
    );
    assert_eq!(failure.reason, UNDO_JOURNAL_HELD);
    assert_eq!(failure.message, format!("{limit} {UNDO_NEXT}"));
    assert!(guard.join("contained-box-refused-v1").is_dir());
    std::fs::remove_dir_all(root).unwrap();
}
