use super::{folder, link, unlink, SHELLS};

#[test]
fn links_point_at_the_runtime_and_unlink_leaves_nothing() {
    let home = tempfile::tempdir().unwrap();
    let runtime = home.path().join("runtime-a");
    let folder = link(home.path(), "claude-code", &runtime).unwrap();
    assert_eq!(folder, home.path().join("shell").join("claude-code"));
    let newer = home.path().join("runtime-b");
    link(home.path(), "claude-code", &newer).unwrap();
    for shell in SHELLS {
        assert_eq!(std::fs::read_link(folder.join(shell)).unwrap(), newer);
    }
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), SHELLS.len());
    unlink(home.path(), "claude-code").unwrap();
    assert!(!folder.exists());
    unlink(home.path(), "claude-code").unwrap();
}

#[test]
fn unlink_keeps_a_file_guard_did_not_link() {
    let home = tempfile::tempdir().unwrap();
    let folder = link(home.path(), "omp", &home.path().join("runtime")).unwrap();
    std::fs::remove_file(folder.join("zsh")).unwrap();
    std::fs::write(folder.join("zsh"), b"").unwrap();
    unlink(home.path(), "omp").unwrap();
    assert!(folder.join("zsh").is_file());
    assert!(!folder.join("bash").exists());
}

#[test]
fn only_a_canonical_harness_name_gets_a_folder() {
    let home = tempfile::tempdir().unwrap();
    for harness in ["", "..", "a/b", "Claude", "x.y"] {
        assert!(folder(home.path(), harness).is_none(), "{harness}");
        assert!(
            link(home.path(), harness, home.path()).is_err(),
            "{harness}"
        );
        assert!(unlink(home.path(), harness).is_err(), "{harness}");
    }
}
