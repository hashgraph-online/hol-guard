use super::{remember, Failure, MESSAGE};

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
    let failure = remember(
        Failure::new("workspace_contained_link_check_budget", "too large"),
        &guard,
        &workspace,
    );
    assert_eq!(failure.message, MESSAGE);
    assert!(guard.join("contained-box-refused-v1").is_dir());
    std::fs::remove_dir_all(guard.join("contained-box-refused-v1")).unwrap();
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
