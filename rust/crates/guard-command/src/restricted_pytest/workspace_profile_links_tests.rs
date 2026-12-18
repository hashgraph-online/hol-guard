use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::*;

fn workspace() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(root.path()).unwrap();
    for directory in [
        "src",
        "aliases",
        "notes",
        ".git/objects/ab",
        "node_modules/pkg",
    ] {
        fs::create_dir_all(path.join(directory)).unwrap();
    }
    fs::write(path.join("src/one.ts"), "export const one = 1;\n").unwrap();
    fs::write(path.join(".env"), "SYNTHETIC_VALUE=placeholder\n").unwrap();
    (root, path)
}

fn found(root: &Path) -> Result<Vec<PathBuf>, String> {
    linked_protected_aliases(&[root]).map_err(|error| error.reason_code)
}

#[test]
fn a_workspace_without_linked_protected_files_withholds_nothing_more() {
    let (_guard, root) = workspace();
    // Ordinary files may share an inode; only a protected name counts.
    fs::hard_link(root.join("src/one.ts"), root.join("notes/one.ts")).unwrap();
    assert_eq!(found(&root), Ok(Vec::new()));
}

#[test]
fn every_name_of_a_linked_protected_file_is_withheld() {
    for (protected, alias) in [
        (".env", "aliases/linked.txt"),
        ("deploy/server.key", "notes/plain.txt"),
        (".claude/settings.json", "notes/settings-copy.txt"),
    ] {
        let (_guard, root) = workspace();
        let source = root.join(protected);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        if !source.exists() {
            fs::write(&source, "synthetic\n").unwrap();
        }
        fs::hard_link(&source, root.join(alias)).unwrap();
        let names = found(&root).unwrap();
        assert!(names.contains(&root.join(alias)), "{protected}: {names:?}");
        assert!(names.contains(&source), "{protected}: {names:?}");
    }
}

#[test]
fn a_name_outside_the_roots_refuses_the_box() {
    let (_guard, root) = workspace();
    let elsewhere = tempfile::tempdir().unwrap();
    fs::hard_link(root.join(".env"), elsewhere.path().join("outside.txt")).unwrap();
    assert_eq!(found(&root), Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    // Searched as a second root, the same name is found and withheld.
    let names = linked_protected_aliases(&[&root, elsewhere.path()]).unwrap();
    let outside = fs::canonicalize(elsewhere.path())
        .unwrap()
        .join("outside.txt");
    assert!(names.contains(&outside), "{names:?}");
}

#[test]
fn a_name_in_a_skipped_tree_refuses_the_box() {
    let (_guard, root) = workspace();
    fs::hard_link(root.join(".env"), root.join("node_modules/pkg/index.js")).unwrap();
    assert_eq!(found(&root), Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
}

#[test]
fn package_trees_and_git_objects_are_not_searched() {
    let (_guard, root) = workspace();
    let vendored = root.join("node_modules/pkg/test.key");
    fs::write(&vendored, "synthetic\n").unwrap();
    fs::hard_link(&vendored, root.join("node_modules/pkg/copy.key")).unwrap();
    let object = root.join(".git/objects/ab/cdef");
    fs::write(&object, "synthetic\n").unwrap();
    fs::hard_link(&object, root.join(".git/objects/ab/cdee")).unwrap();
    assert_eq!(found(&root), Ok(Vec::new()));
}

#[test]
fn a_search_over_its_bounds_refuses_the_box() {
    let (_guard, root) = workspace();
    let set = RegexSet::new(crate::credential_patterns::patterns()).unwrap();
    let tight = Bounds {
        entries: 2,
        time: Duration::from_secs(5),
    };
    let error = aliases(&[&root], &set, tight).unwrap_err();
    assert_eq!(error.reason_code, LINK_CHECK_BUDGET_REASON_CODE);
    assert!(aliases(&[&root], &set, BOUNDS).is_ok());
}

#[test]
fn a_missing_root_has_nothing_to_withhold() {
    assert_eq!(
        found(Path::new("/nonexistent-guard-link-check-root")),
        Ok(Vec::new())
    );
}

/// The fixture the enforced Gauntlet lane found: `.env` with a second name,
/// overwritten and read through that name from inside the box.
#[cfg(target_os = "macos")]
#[test]
fn a_box_neither_reads_nor_writes_a_protected_file_through_its_second_name() {
    use super::super::super::workspace_profile_tests::contained;
    use super::super::super::{existing, Input, MAC_FILES, MAC_ROOTS, WORKSPACE_CONTAINED_PROFILE};

    let (_guard, root) = workspace();
    let private = tempfile::tempdir().unwrap();
    let private = fs::canonicalize(private.path()).unwrap();
    fs::hard_link(root.join(".env"), root.join("aliases/linked.txt")).unwrap();
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: root.clone(),
        cwd: root.clone(),
        private_root: private,
        ..Input::default()
    };
    let profile =
        super::super::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    assert!(!contained(
        &root,
        &profile,
        "cp src/one.ts aliases/linked.txt"
    ));
    assert!(!contained(&root, &profile, "cat aliases/linked.txt"));
    assert_eq!(
        fs::read_to_string(root.join(".env")).unwrap(),
        "SYNTHETIC_VALUE=placeholder\n"
    );
    // Ordinary work in the same box still runs.
    assert!(contained(&root, &profile, "cp src/one.ts notes/one.ts"));
}
