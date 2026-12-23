use std::fs;
use std::io::Read;

use super::{file_in_tree, open, parse, prune_file, tree_name, tree_of};
use crate::record::encode;

#[test]
fn only_names_a_capture_writes_are_accepted() {
    assert_eq!(parse("12"), Some(("12", None)));
    let inner = file_in_tree(&tree_name(3), b"src/lib.rs");
    assert_eq!(parse(&inner), Some(("t3", Some(b"src/lib.rs".to_vec()))));
    assert_eq!(tree_of(&inner), Some("t3"));
    assert_eq!(tree_of("12"), None);
    for refused in [
        String::new(),
        "x".to_owned(),
        "../0".to_owned(),
        "t:".to_owned() + &encode(b"a"),
        "3:".to_owned() + &encode(b"a"),
        "t3:zz".to_owned(),
        "t3:".to_owned(),
        "t3:".to_owned() + &encode(b"../a"),
        "t3:".to_owned() + &encode(b"a/./b"),
        "t3:".to_owned() + &encode(b"/etc/hosts"),
        "t3:".to_owned() + &encode(b"a//b"),
        "t3:".to_owned() + &encode(b"a\0b"),
    ] {
        assert_eq!(parse(&refused), None, "{refused}");
    }
}

#[test]
fn a_file_in_a_tree_opens_and_a_link_in_the_tree_is_never_followed() {
    let blobs = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret"), "outside\n").unwrap();
    fs::create_dir_all(blobs.path().join("t0/src")).unwrap();
    fs::write(blobs.path().join("t0/src/lib.rs"), "kept\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), blobs.path().join("t0/linked")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret"),
        blobs.path().join("t0/src/leaf"),
    )
    .unwrap();
    std::os::unix::fs::symlink(blobs.path().join("t0"), blobs.path().join("t1")).unwrap();

    let mut text = String::new();
    open(blobs.path(), &file_in_tree("t0", b"src/lib.rs"))
        .unwrap()
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, "kept\n");
    assert!(open(blobs.path(), &file_in_tree("t0", b"linked/secret")).is_none());
    assert!(open(blobs.path(), &file_in_tree("t0", b"src/leaf")).is_none());
    assert!(open(blobs.path(), &file_in_tree("t1", b"src/lib.rs")).is_none());
}

#[test]
fn pruning_a_kept_blob_does_not_follow_a_tree_or_parent_link() {
    let blobs = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("marker"), "outside\n").unwrap();
    fs::create_dir_all(blobs.path().join("t0/src")).unwrap();
    fs::write(blobs.path().join("t0/src/lib.rs"), "kept\n").unwrap();
    fs::write(blobs.path().join("0"), "flat\n").unwrap();
    std::os::unix::fs::symlink(outside.path(), blobs.path().join("t0/linked")).unwrap();
    std::os::unix::fs::symlink(outside.path(), blobs.path().join("t1")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("marker"),
        blobs.path().join("t0/src/leaf"),
    )
    .unwrap();

    assert!(prune_file(blobs.path(), &file_in_tree("t0", b"linked/marker")).is_none());
    assert!(prune_file(blobs.path(), &file_in_tree("t1", b"marker")).is_none());
    assert!(prune_file(blobs.path(), &file_in_tree("t0", b"src/leaf")).is_some());
    assert_eq!(
        fs::read_to_string(outside.path().join("marker")).unwrap(),
        "outside\n"
    );
    assert!(prune_file(blobs.path(), &file_in_tree("t0", b"src/lib.rs")).is_some());
    assert!(!blobs.path().join("t0/src/lib.rs").exists());
    assert!(prune_file(blobs.path(), "0").is_some());
    assert!(!blobs.path().join("0").exists());
}
