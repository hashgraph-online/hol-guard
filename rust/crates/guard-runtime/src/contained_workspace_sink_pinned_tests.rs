use std::os::unix::fs::symlink;

use super::super::super::plan_check::pin_for_test;
use super::copies;

#[test]
fn the_copy_holds_what_was_pinned_after_the_path_is_swapped() {
    let root = tempfile::tempdir_in("/tmp").expect("temporary folder");
    let at = std::fs::canonicalize(root.path()).expect("canonical");
    let (script, other) = (at.join("s.py"), at.join("other.txt"));
    std::fs::write(&script, "pinned").expect("script");
    std::fs::write(&other, "outside").expect("other");
    let pinned = pin_for_test(&script);
    let found = copies(&pinned, &at.join("copies")).expect("copied");
    std::fs::remove_file(&script).expect("remove");
    symlink(&other, &script).expect("swap");
    let copy = &found[script.to_str().expect("text")];
    assert_eq!(std::fs::read_to_string(copy).expect("copy"), "pinned");
}

#[test]
fn a_file_swapped_for_a_link_after_the_pin_is_not_copied() {
    let root = tempfile::tempdir_in("/tmp").expect("temporary folder");
    let at = std::fs::canonicalize(root.path()).expect("canonical");
    let (script, other) = (at.join("s.py"), at.join("other.txt"));
    std::fs::write(&script, "pinned").expect("script");
    std::fs::write(&other, "outside").expect("other");
    let pinned = pin_for_test(&script);
    std::fs::remove_file(&script).expect("remove");
    symlink(&other, &script).expect("swap");
    assert!(copies(&pinned, &at.join("copies")).is_none());
}

#[test]
fn a_folder_swapped_for_a_link_after_the_pin_is_not_copied() {
    let root = tempfile::tempdir_in("/tmp").expect("temporary folder");
    let at = std::fs::canonicalize(root.path()).expect("canonical");
    let (folder, other) = (at.join("scratch"), at.join("other"));
    std::fs::create_dir(&folder).expect("folder");
    std::fs::create_dir(&other).expect("other");
    std::fs::write(other.join("rows.txt"), "outside").expect("rows");
    let pinned = pin_for_test(&folder);
    std::fs::remove_dir(&folder).expect("remove");
    symlink(&other, &folder).expect("swap");
    assert!(copies(&pinned, &at.join("copies")).is_none());
}

#[test]
fn a_folder_copies_its_files_and_keeps_its_links_as_links() {
    let root = tempfile::tempdir_in("/tmp").expect("temporary folder");
    let at = std::fs::canonicalize(root.path()).expect("canonical");
    let folder = at.join("scratch");
    std::fs::create_dir_all(folder.join("nested")).expect("folder");
    std::fs::write(folder.join("nested/rows.txt"), "rows").expect("rows");
    symlink("nested/rows.txt", folder.join("latest")).expect("link");
    let found = copies(&pin_for_test(&folder), &at.join("copies")).expect("copied");
    let copy = std::path::PathBuf::from(&found[folder.to_str().expect("text")]);
    assert_eq!(
        std::fs::read_to_string(copy.join("latest")).expect("linked"),
        "rows"
    );
    assert!(std::fs::symlink_metadata(copy.join("latest"))
        .expect("link")
        .file_type()
        .is_symlink());
}
