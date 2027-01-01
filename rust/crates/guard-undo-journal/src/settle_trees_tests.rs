use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};

use super::trim;
use crate::dropped::REMOVED_AT_ONCE;
use crate::record::{Origin, Prior};
use crate::store::{CallWriter, Journal};
use crate::trees;

/// A call holding one tree with `files`, as a capture leaves it. Written by
/// hand, so the tests also run where whole directories cannot be cloned.
fn call_with_tree(journal: &Journal, root: &std::path::Path, files: &[&str]) -> CallWriter {
    let mut writer = journal.begin("s", root, Origin::Run).unwrap();
    let (tree, target) = writer.new_tree();
    for file in files {
        let path = target.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, format!("{file} before")).unwrap();
        writer.keep(
            file.as_bytes(),
            Prior::File {
                mode: 0o644,
                len: 1,
                blob: trees::file_in_tree(&tree, file.as_bytes()),
            },
        );
    }
    writer
}

fn unchanged(files: &[&str]) -> HashSet<Vec<u8>> {
    files.iter().map(|file| file.as_bytes().to_vec()).collect()
}

fn blob_of(writer: &CallWriter, index: usize) -> String {
    match &writer.entries()[index].prior {
        Prior::File { blob, .. } => blob.clone(),
        other => panic!("not a file: {other:?}"),
    }
}

/// One edited file in a large project used to cost one unlink for every
/// other file before the run could return.
#[test]
fn a_few_kept_files_leave_the_old_tree_to_be_dropped_whole() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = call_with_tree(
        &journal,
        root.path(),
        &["a/b/one", "a/b/two", "a/three", "four"],
    );
    let dropped = trim(&mut writer, &unchanged(&["a/b/two", "a/three", "four"]));

    assert_eq!(dropped.trees, [writer.blob_path("t0")]);
    assert!(dropped.blobs.is_empty(), "{:?}", dropped.blobs);
    assert_eq!(writer.entries().len(), 1);
    let blob = blob_of(&writer, 0);
    assert_eq!(blob, trees::file_in_tree("t1", b"a/b/one"));
    // The record in place still names the old tree until the new one is
    // written, so both names must hold the bytes here.
    assert!(writer.blob_path("t0/a/b/one").exists());
    fs::remove_dir_all(&dropped.trees[0]).unwrap();
    let mut kept = trees::open(writer.blobs_dir(), &blob).unwrap();
    let mut text = String::new();
    std::io::Read::read_to_string(&mut kept, &mut text).unwrap();
    assert_eq!(text, "a/b/one before");
    assert_eq!(kept.metadata().unwrap().nlink(), 1);
}

/// The files the record keeps stay in the old tree as well, so they count
/// towards whether the run may remove that tree itself.
#[test]
fn a_dropped_tree_counts_the_files_it_still_shares() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let names: Vec<String> = (0..REMOVED_AT_ONCE + 1).map(|n| format!("f{n}")).collect();
    let files: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut writer = call_with_tree(&journal, root.path(), &files);
    let dropped = trim(&mut writer, &unchanged(&files[100..]));

    assert_eq!(dropped.trees, [writer.blob_path("t0")]);
    let held = fs::read_dir(&dropped.trees[0]).unwrap().count();
    assert_eq!(held, REMOVED_AT_ONCE + 1);
    assert_eq!(dropped.tree_entries, held);
}

#[test]
fn a_tree_most_of_which_is_kept_stays() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = call_with_tree(&journal, root.path(), &["one", "two", "three"]);
    let dropped = trim(&mut writer, &unchanged(&["three"]));

    assert!(dropped.trees.is_empty(), "{:?}", dropped.trees);
    assert_eq!(dropped.blobs, [trees::file_in_tree("t0", b"three")]);
    assert_eq!(blob_of(&writer, 0), trees::file_in_tree("t0", b"one"));
    assert!(!writer.blob_path("t1").exists());
}

#[test]
fn a_tree_no_kept_file_is_in_is_dropped_without_a_new_one() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = call_with_tree(&journal, root.path(), &["one", "two"]);
    let dropped = trim(&mut writer, &unchanged(&["one", "two"]));

    assert_eq!(dropped.trees, [writer.blob_path("t0")]);
    assert!(dropped.blobs.is_empty(), "{:?}", dropped.blobs);
    assert!(!writer.blob_path("t1").exists());
}

/// A copy that cannot be moved keeps the old tree, and the record names it.
#[test]
fn a_file_that_cannot_be_moved_keeps_the_old_tree() {
    let home = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("one"), "outside").unwrap();
    let journal = Journal::open(home.path()).unwrap();
    let mut writer = call_with_tree(&journal, root.path(), &["a/one", "two", "three"]);
    let parent = writer.blob_path("t0/a");
    fs::remove_dir_all(&parent).unwrap();
    symlink(outside.path(), &parent).unwrap();
    let mut dropped = trim(&mut writer, &unchanged(&["two", "three"]));

    assert!(dropped.trees.is_empty(), "{:?}", dropped.trees);
    dropped.blobs.sort();
    let mut left = [
        trees::file_in_tree("t0", b"three"),
        trees::file_in_tree("t0", b"two"),
    ];
    left.sort();
    assert_eq!(dropped.blobs, left);
    assert_eq!(blob_of(&writer, 0), trees::file_in_tree("t0", b"a/one"));
    assert!(!writer.blob_path("t1").exists());
    assert_eq!(
        fs::metadata(outside.path().join("one")).unwrap().nlink(),
        1,
        "a link planted in the tree was followed"
    );
}
