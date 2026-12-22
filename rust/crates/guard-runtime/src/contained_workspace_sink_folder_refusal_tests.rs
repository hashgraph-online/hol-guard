use super::{remember, Failure, MESSAGE};
use serde_json::json;

#[test]
fn a_folder_refusal_is_noted_and_says_a_retry_asks() {
    let root = std::env::temp_dir().join(format!("guard-refusal-{}", std::process::id()));
    let (workspace, guard) = (root.join("ws"), root.join("guard"));
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&guard).unwrap();
    let input = json!({"workspace": workspace, "guard_home": guard});
    let other = remember(
        Failure::new("workspace_contained_write_denied", "x"),
        &input,
    );
    assert_eq!(other.message, "x");
    let failure = remember(
        Failure::new("workspace_contained_link_check_budget", "too large"),
        &input,
    );
    assert_eq!(failure.message, MESSAGE);
    assert!(guard.join("contained-box-refused-v1").is_dir());
    std::fs::remove_dir_all(root).unwrap();
}
