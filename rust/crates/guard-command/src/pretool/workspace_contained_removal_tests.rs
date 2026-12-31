use std::path::Path;

/// A destructive operand is resolved from the directory its segment runs
/// in. `cd build && rm -f ../*` names every entry at the workspace root,
/// which is the loss this screen refuses, even though the same operand
/// read from the root would point at the root's parent.
#[test]
fn a_parent_glob_after_a_descent_names_the_workspace_root() {
    let workspace = Path::new("/synthetic/workspace");
    assert!(super::broad_target("../*", workspace, 1));
    assert!(super::broad_target("..", workspace, 1));
    assert!(super::broad_target("../../*", workspace, 2));
    // Without a proven descent the same operand leaves the workspace, and
    // the reach checks refuse it before this one is asked.
    assert!(!super::broad_target("../*", workspace, 0));
    // A named entry one level down is ordinary build output.
    assert!(!super::broad_target("../target", workspace, 1));
    assert!(!super::broad_target("out", workspace, 1));
}

/// An in-place edit whose backup suffix sends the original elsewhere is not
/// a harmless step before a removal: `sed --in-place='.gocache/*' d notes.txt
/// && rm -rf .gocache` would move the notes into the cache and delete them.
#[test]
fn a_backup_suffix_that_leaves_the_file_is_not_an_in_place_edit() {
    let edit = |words: &[&str]| {
        super::in_place_edit(&words.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>())
    };
    assert!(edit(&["-i", "s/a/b/", "notes.txt"]));
    assert!(edit(&["-i.bak", "s/a/b/", "notes.txt"]));
    assert!(edit(&["--in-place=.orig", "s/a/b/", "notes.txt"]));
    assert!(edit(&["--in-place", "s/a/b/", "notes.txt"]));
    assert!(!edit(&["--in-place=.gocache/*", "d", "notes.txt"]));
    assert!(!edit(&["-i.gocache/*", "d", "notes.txt"]));
    assert!(!edit(&["-Ei*.bak", "d", "notes.txt"]));
    assert!(!edit(&["-ibackup/", "d", "notes.txt"]));
}

#[test]
fn only_missing_metadata_proves_a_removal_target_absent() {
    use std::io::{Error, ErrorKind};
    assert!(!super::metadata_error_keeps_review(&Error::from(
        ErrorKind::NotFound
    )));
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::NotADirectory,
        ErrorKind::InvalidData,
        ErrorKind::Interrupted,
        ErrorKind::Other,
    ] {
        assert!(super::metadata_error_keeps_review(&Error::from(kind)));
    }
}
