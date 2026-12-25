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

#[test]
fn a_lent_path_that_moves_to_another_place_refuses_the_launch() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    for project in ["named", "other"] {
        std::fs::create_dir_all(root.join(project).join("data")).unwrap();
        std::fs::write(root.join(project).join("data/rows.csv"), project).unwrap();
    }
    let named = root.join("named");
    let lent = [named.join("data"), named.join("data/rows.csv")];
    let pinned = pin_lent(&lent);
    assert!(reads_unchanged(&pinned));
    std::fs::write(named.join("data/more.csv"), "1").unwrap();
    std::fs::write(&lent[1], "rewritten in place").unwrap();
    assert!(reads_unchanged(&pinned));

    // The folder above it becomes a link into the other project.
    std::fs::rename(&named, root.join("moved")).unwrap();
    std::os::unix::fs::symlink(root.join("other"), &named).unwrap();
    for path in &pinned {
        assert!(!reads_unchanged(std::slice::from_ref(path)));
    }
    // Pinned only now, it is the other project's file under the lent name.
    for path in &lent {
        assert!(!reads_unchanged(&pin_lent(std::slice::from_ref(path))));
    }
}
