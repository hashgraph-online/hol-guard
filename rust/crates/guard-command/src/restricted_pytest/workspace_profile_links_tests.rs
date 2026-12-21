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
fn the_search_is_timed_as_the_protected_name_stage_and_changes_nothing() {
    let (_guard, root) = workspace();
    fs::hard_link(root.join(".env"), root.join("aliases/linked.txt")).unwrap();
    clock::reset();
    let first = found(&root);
    let timed = clock::snapshot();
    assert_eq!(timed.get(Stage::ProtectedNames).count, 1);
    assert_eq!(timed.timed().count(), 1);
    clock::reset();
    assert_eq!(found(&root), first);
    let names = first.unwrap();
    assert!(
        names.contains(&root.join("aliases/linked.txt")),
        "{names:?}"
    );
    assert!(names.contains(&root.join(".env")), "{names:?}");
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
fn a_linked_git_configuration_is_withheld() {
    let (_guard, root) = workspace();
    fs::write(root.join(".git/config"), "[core]\n").unwrap();
    fs::hard_link(root.join(".git/config"), root.join("notes/plain.txt")).unwrap();
    let names = found(&root).unwrap();
    assert!(names.contains(&root.join("notes/plain.txt")), "{names:?}");
}

#[test]
fn the_file_behind_a_protected_symbolic_link_is_withheld() {
    let (_guard, root) = workspace();
    fs::remove_file(root.join(".env")).unwrap();
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/material.bin"), "synthetic\n").unwrap();
    std::os::unix::fs::symlink(root.join("data/material.bin"), root.join(".env")).unwrap();
    fs::hard_link(root.join("data/material.bin"), root.join("notes/copy.txt")).unwrap();
    let names = found(&root).unwrap();
    assert!(names.contains(&root.join("data/material.bin")), "{names:?}");
    assert!(names.contains(&root.join("notes/copy.txt")), "{names:?}");
    // The link itself is not a name of the file.
    assert!(!names.contains(&root.join(".env")), "{names:?}");
}

#[test]
fn the_names_inside_of_a_file_a_protected_link_reaches_outside_are_withheld() {
    let (_guard, root) = workspace();
    let outer = tempfile::tempdir().unwrap();
    let target = fs::canonicalize(outer.path()).unwrap().join("material.bin");
    fs::write(&target, "synthetic\n").unwrap();
    fs::remove_file(root.join(".env")).unwrap();
    std::os::unix::fs::symlink(&target, root.join(".env")).unwrap();
    fs::hard_link(&target, root.join("notes/copy.txt")).unwrap();
    assert_eq!(found(&root), Ok(vec![root.join("notes/copy.txt")]));
}

#[test]
fn a_folder_that_only_ends_in_git_is_searched() {
    let (_guard, root) = workspace();
    fs::create_dir_all(root.join("notes.git/objects")).unwrap();
    let hidden = root.join("notes.git/objects/.env");
    fs::write(&hidden, "synthetic\n").unwrap();
    fs::hard_link(&hidden, root.join("notes/copy.txt")).unwrap();
    let names = found(&root).unwrap();
    assert!(names.contains(&root.join("notes/copy.txt")), "{names:?}");
}

#[test]
fn a_directory_the_search_cannot_list_refuses_the_box() {
    use std::os::unix::fs::PermissionsExt;
    let (_guard, root) = workspace();
    let closed = root.join("closed");
    fs::create_dir_all(&closed).unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
    let listable = fs::read_dir(&closed).is_ok();
    let result = found(&root);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o755)).unwrap();
    // A superuser lists every directory, so there is nothing to refuse.
    if !listable {
        assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    }
}

#[test]
fn a_protected_file_whose_link_count_cannot_be_read_refuses_the_box() {
    use std::os::unix::fs::PermissionsExt;
    let (_guard, root) = workspace();
    let sealed = root.join("sealed");
    fs::create_dir_all(&sealed).unwrap();
    fs::write(sealed.join(".env"), "synthetic\n").unwrap();
    // Listable but not searchable: names are read, metadata is not.
    fs::set_permissions(&sealed, fs::Permissions::from_mode(0o444)).unwrap();
    let blocked = fs::symlink_metadata(sealed.join(".env")).is_err();
    let result = found(&root);
    fs::set_permissions(&sealed, fs::Permissions::from_mode(0o755)).unwrap();
    // A superuser reads every entry, so there is nothing to refuse.
    if blocked {
        assert_eq!(result, Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
    }
}

#[test]
fn a_protected_file_under_a_name_that_is_not_text_is_still_found() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let (_guard, root) = workspace();
    let folder = root.join(OsStr::from_bytes(b"folder\xff"));
    // Some filesystems accept only text names; there is nothing to check.
    if fs::create_dir_all(&folder).is_err() {
        return;
    }
    fs::write(folder.join(".env"), "synthetic\n").unwrap();
    fs::hard_link(folder.join(".env"), root.join("notes/ordinary.txt")).unwrap();
    // The name the box would have to withhold is not text, so it refuses.
    assert_eq!(found(&root), Err(LINKED_PROTECTED_REASON_CODE.to_owned()));
}

#[test]
fn every_directory_above_a_withheld_name_is_pinned() {
    let (_guard, root) = workspace();
    let aliases = vec![root.join("aliases/deep/linked.txt"), root.join(".env")];
    let pinned = alias_ancestors(&[&root], &aliases);
    assert_eq!(
        pinned,
        vec![root.join("aliases"), root.join("aliases/deep")]
    );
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

/// Another process clears a build or cache tree while the search runs:
/// directories listed but not yet read are gone, and so is nothing the box
/// could reach.
#[test]
fn a_directory_removed_while_the_search_runs_is_passed_over() {
    let (_guard, root) = workspace();
    let churn = root.join("churn");
    for index in 0..8 {
        fs::create_dir_all(churn.join(format!("d{index}/inner"))).unwrap();
        fs::write(churn.join(format!("d{index}/file.txt")), "x\n").unwrap();
    }
    let mut cleared = false;
    let walked = walk(&churn, BOUNDS, |path, _, _, _| {
        if cleared {
            return;
        }
        cleared = true;
        // Every directory but the one being read was listed and is pending.
        for index in 0..8 {
            let directory = churn.join(format!("d{index}"));
            if !path.starts_with(&directory) {
                fs::remove_dir_all(&directory).unwrap();
            }
        }
    });
    assert!(cleared);
    assert!(walked.is_ok(), "{:?}", walked.err().map(|e| e.reason_code));
}

#[test]
fn a_protected_file_removed_while_the_search_runs_is_gone() {
    let (_guard, root) = workspace();
    let mut stats = Vec::new();
    walk(&root, BOUNDS, |path, relative, _, metadata| {
        if relative == ".env" {
            fs::remove_file(path).unwrap();
            stats.push(matches!(metadata(), Stat::Gone));
        }
    })
    .unwrap();
    assert_eq!(stats, vec![true]);
    assert_eq!(found(&root), Ok(Vec::new()));
}

/// The root is resolved before the search begins, so a root that is not
/// there still refuses rather than counting as removed.
#[test]
fn a_root_the_walk_cannot_read_still_refuses() {
    let (_guard, root) = workspace();
    let missing = root.join("never-created");
    let error = walk(&missing, BOUNDS, |_, _, _, _| {}).unwrap_err();
    assert_eq!(error.reason_code, LINKED_PROTECTED_REASON_CODE);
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
    // Nor can it move the second name to a path no rule names.
    assert!(!contained(&root, &profile, "mv aliases moved"));
    assert!(!contained(&root, &profile, "cat moved/linked.txt"));
    assert_eq!(
        fs::read_to_string(root.join(".env")).unwrap(),
        "SYNTHETIC_VALUE=placeholder\n"
    );
    // Ordinary work in the same box still runs.
    assert!(contained(&root, &profile, "cp src/one.ts notes/one.ts"));
}
