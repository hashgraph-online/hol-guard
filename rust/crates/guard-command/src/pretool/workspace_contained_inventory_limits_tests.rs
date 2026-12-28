//! Complete-inventory limits used before any nested checkout question.

use super::{below_with_limits, Incomplete};

#[test]
fn leaf_only_output_at_the_depth_boundary_is_complete() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let leaf = root.join("leaf");
    std::fs::create_dir(&leaf).unwrap();
    std::fs::write(leaf.join("output"), b"synthetic").unwrap();
    assert_eq!(below_with_limits(root, 1, 10, 12), Ok(Vec::new()));

    std::fs::create_dir(leaf.join("unvisited")).unwrap();
    assert_eq!(
        below_with_limits(root, 1, 10, 12),
        Err(Incomplete::DepthLimit)
    );
}

#[test]
fn entry_limit_is_incomplete_only_when_an_entry_remains() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    for name in ["one", "two"] {
        std::fs::write(root.join(name), b"synthetic").unwrap();
    }
    assert_eq!(below_with_limits(root, 0, 2, 12), Ok(Vec::new()));
    assert_eq!(
        below_with_limits(root, 0, 1, 12),
        Err(Incomplete::EntryLimit)
    );
}

#[test]
fn exact_checkout_limit_does_not_discard_remaining_ordinary_entries() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let first = root.join("first");
    std::fs::create_dir(&first).unwrap();
    std::fs::write(first.join(".git"), b"synthetic marker").unwrap();
    std::fs::create_dir(root.join("ordinary")).unwrap();
    std::fs::write(root.join("ordinary/output"), b"synthetic").unwrap();
    assert_eq!(below_with_limits(root, 2, 16, 1), Ok(vec![first]));

    let second = root.join("second");
    std::fs::create_dir(&second).unwrap();
    std::fs::write(second.join(".git"), b"synthetic marker").unwrap();
    assert_eq!(
        below_with_limits(root, 2, 16, 1),
        Err(Incomplete::CheckoutLimit)
    );
}

#[test]
fn a_metadata_error_is_not_an_empty_inventory_but_a_file_is() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    assert_eq!(
        below_with_limits(&root.join("missing"), 1, 10, 12),
        Err(Incomplete::Metadata)
    );
    let file = root.join("output");
    std::fs::write(&file, b"synthetic").unwrap();
    assert_eq!(below_with_limits(&file, 0, 0, 0), Ok(Vec::new()));
}
