use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use super::super::tests::{credential_workspace, found};
use crate::restricted_pytest::credentials::{patterns, seatbelt_string};
use crate::restricted_pytest::profiles::workspace_profile;
use crate::restricted_pytest::profiles::workspace_profile_tests::input;

/// A workspace with a hooks folder, and an empty folder beside it.
fn linked(name: &str) -> (PathBuf, PathBuf) {
    let root = credential_workspace(name);
    fs::create_dir_all(root.join(".git/hooks")).unwrap();
    fs::create_dir_all(root.join("scripts")).unwrap();
    let outside = root.with_extension("outside");
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&outside).unwrap();
    (root, outside)
}

fn profile(root: &Path) -> String {
    workspace_profile::compose(&input(root.to_str().unwrap()), &[], &[]).unwrap()
}

fn unreadable(profile: &str, name: &Path) -> bool {
    let literal = format!("(literal {})", seatbelt_string(name.to_str().unwrap()));
    profile
        .lines()
        .any(|line| line.starts_with("(deny file-read* ") && line.contains(&literal))
}

/// A gating hook's script loses only its read denial, and only where that
/// denial is by literal name. The read denials by pattern are exactly the
/// credential patterns: the other protected families deny writes alone, so a
/// link never opens a file that a pattern hides.
#[test]
fn the_only_patterns_that_hide_a_file_are_the_credential_patterns() {
    let (root, outside) = linked("read-patterns");
    let profile = profile(&root);
    let hidden: BTreeSet<&str> = profile
        .lines()
        .filter(|line| line.starts_with("(deny file-read") && line.contains("(regex "))
        .collect();
    let expected: Vec<String> = patterns()
        .iter()
        .map(|pattern| {
            let pattern = seatbelt_string(pattern);
            format!("(deny file-read* file-write* (regex {pattern}))")
        })
        .collect();
    assert_eq!(hidden, expected.iter().map(String::as_str).collect());
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(outside);
}

#[test]
fn a_gating_script_with_a_name_outside_the_workspace_is_not_opened() {
    // The control: the same link with no other name leaves the script readable.
    let (root, outside) = linked("hooked-inside");
    fs::write(root.join("scripts/x"), "#!/bin/sh\n").unwrap();
    symlink("../../scripts/x", root.join(".git/hooks/pre-commit")).unwrap();
    assert!(!unreadable(&profile(&root), &root.join("scripts/x")));
    // A second name outside cannot be withheld, so no box is composed.
    fs::hard_link(root.join("scripts/x"), outside.join("x")).unwrap();
    assert!(found(&root).is_err());
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(outside);
}

#[test]
fn a_gating_link_out_of_the_workspace_stays_closed_under_every_name() {
    let (root, outside) = linked("hooked-outside");
    fs::write(outside.join("x"), "#!/bin/sh\n").unwrap();
    fs::hard_link(outside.join("x"), root.join("scripts/x")).unwrap();
    symlink(outside.join("x"), root.join(".git/hooks/pre-commit")).unwrap();
    let profile = profile(&root);
    // Its name inside is withheld; the link leads out of every granted root.
    assert!(unreadable(&profile, &root.join("scripts/x")));
    assert!(!profile.contains(&seatbelt_string(outside.to_str().unwrap())));
    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(outside);
}

/// On a disk that ignores case, Git takes `.GIT` for a repository too.
#[test]
fn a_repository_folder_is_found_in_any_case() {
    use super::super::walker::nested_repository;
    let root = std::env::temp_dir().join(format!("guard-nested-case-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let marker = root.join("sub/.GIT/HEAD");
    std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
    std::fs::write(&marker, "ref: refs/heads/main\n").unwrap();
    let ignores_case = root.join("sub/.git").exists();
    assert_eq!(
        nested_repository(&marker, "sub/.GIT/HEAD"),
        ignores_case.then(|| root.join("sub"))
    );
    let note = root.join("sub/notes.git/HEAD");
    assert_eq!(nested_repository(&note, "sub/notes.git/HEAD"), None);
    let _ = std::fs::remove_dir_all(root);
}
