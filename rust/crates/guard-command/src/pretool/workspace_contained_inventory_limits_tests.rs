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

#[test]
fn a_checkout_deep_in_a_wide_folder_is_found() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    for number in 0..200 {
        std::fs::create_dir_all(root.join(format!("{number}/a/b/c/d/e/f"))).unwrap();
    }
    assert_eq!(super::search::below(root), Ok(Vec::new()));
    let deep = root.join("150/a/b/c/d/e/f");
    std::fs::write(deep.join(".git"), b"synthetic marker").unwrap();
    assert_eq!(super::search::below(root), Ok(vec![deep]));
}

#[test]
fn a_search_out_of_time_is_not_a_complete_one() {
    let fixture = tempfile::tempdir().unwrap();
    let now = std::time::Instant::now();
    assert_eq!(
        super::search::search(fixture.path(), 4, 10, 12, now),
        Err(Incomplete::TimeLimit)
    );
}

#[test]
fn one_decision_reads_a_folder_once_and_the_next_reads_it_again() {
    // The readings of one command share an answer. The command starts only
    // after the last of them, so a new search between two of them would not
    // see more of what changes before it runs.
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    super::search::call_began();
    assert_eq!(super::search::below(root), Ok(Vec::new()));
    std::fs::write(root.join(".git"), b"synthetic marker").unwrap();
    assert_eq!(super::search::below(root), Ok(Vec::new()));
    super::search::call_ended();
    assert_eq!(super::search::below(root), Ok(vec![root.to_path_buf()]));
}
