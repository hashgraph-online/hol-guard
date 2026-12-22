use super::*;

#[test]
fn a_granted_file_that_was_never_there_is_not_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing.log");
    let pinned = pin_for_test(&missing);

    // Absent at both looks, which is not the same as checked.
    assert!(!reads_unchanged(&pinned));
    std::fs::write(&missing, "appeared").unwrap();
    assert!(!reads_unchanged(&pinned));
    // Once it can be checked it is, and a run with no grant has nothing to
    // compare.
    assert!(reads_unchanged(&pin_for_test(&missing)));
    assert!(reads_unchanged(&[]));
}
