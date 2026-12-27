//! A repository someone cloned on the same disk shares the indexes of its
//! object store with the copy, whose names are outside the box's roots.

use std::fs;
use std::path::{Path, PathBuf};

use super::names::git_object_index;
use super::*;

const INDEXES: [&str; 4] = [
    ".git/objects/info/packs",
    ".git/objects/info/commit-graph",
    ".git/objects/info/commit-graphs/commit-graph-chain",
    ".git/objects/info/commit-graphs/graph-b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2.graph",
];

/// What Git writes in the index at `INDEXES[at]`.
fn index(at: usize) -> String {
    match at {
        0 => format!("P pack-{}.pack\n\n", "a1".repeat(20)),
        2 => format!("{}\n", "b2".repeat(20)),
        _ => "CGPH\u{1}\u{1}synthetic".to_owned(),
    }
}

/// A repository and the folder of its local copy.
fn cloned() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let base = tempfile::tempdir().unwrap();
    let path = fs::canonicalize(base.path()).unwrap();
    let (root, copy) = (path.join("project"), path.join("copy"));
    for directory in [
        ".git/objects/info/commit-graphs",
        ".git/hooks",
        "node_modules/pkg",
        "notes",
    ] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    fs::create_dir(&copy).unwrap();
    for (at, name) in INDEXES.iter().enumerate() {
        fs::write(root.join(name), index(at)).unwrap();
        fs::hard_link(root.join(name), copy.join(format!("index-{at}"))).unwrap();
    }
    (base, root, copy)
}

fn names(root: &Path) -> Result<Withheld, String> {
    protected_names(&[root], &mut Found::default()).map_err(|error| error.reason_code)
}

#[test]
fn a_repository_with_a_local_clone_keeps_its_box() {
    let (_guard, root, _) = cloned();
    let withheld = names(&root).unwrap();
    assert!(withheld.closed.is_empty(), "{:?}", withheld.closed);
    assert!(withheld.unwritable.is_empty(), "{:?}", withheld.unwritable);
    for name in INDEXES {
        assert!(withheld.indexes.contains(&root.join(name)), "{name}");
    }
    // A backend that hides what it is given is not told to hide them.
    assert_eq!(
        linked_protected_aliases(&[&root]).unwrap(),
        Vec::<PathBuf>::new()
    );
    assert!(nested_repositories_within(&[&root], BOUNDS).is_ok());
}

#[test]
fn a_linked_worktree_beside_that_repository_keeps_its_box() {
    let (guard, root, _) = cloned();
    let tree = fs::canonicalize(guard.path()).unwrap().join("tree");
    fs::create_dir(&tree).unwrap();
    assert!(nested_repositories_within(&[&tree, &root], BOUNDS).is_ok());
}

#[test]
fn another_name_of_an_index_inside_the_roots_is_not_writable() {
    let (_guard, root, _) = cloned();
    let packaged = root.join("node_modules/pkg/index.js");
    fs::hard_link(root.join(INDEXES[0]), &packaged).unwrap();
    assert_eq!(names(&root).unwrap().unwritable, vec![packaged]);
    // An ordinary name with a name elsewhere is hidden, as any such file is.
    let ordinary = root.join("notes/packs.txt");
    fs::hard_link(root.join(INDEXES[1]), &ordinary).unwrap();
    assert!(names(&root).unwrap().closed.contains(&ordinary));
}

#[test]
fn every_other_protected_file_linked_from_outside_still_refuses() {
    for protected in [
        ".git/config",
        ".git/hooks/pre-commit",
        ".git/objects/info/alternates",
        ".git/objects/info/http-alternates",
        ".git/objects/info/commit-graphs/other",
        ".env",
    ] {
        let (_guard, root, copy) = cloned();
        fs::write(root.join(protected), "synthetic\n").unwrap();
        fs::hard_link(root.join(protected), copy.join("other")).unwrap();
        assert_eq!(
            names(&root).err().as_deref(),
            Some(LINKED_PROTECTED_REASON_CODE),
            "{protected}"
        );
    }
}

#[test]
fn a_secret_linked_under_an_index_name_is_judged_as_the_secret() {
    let (_guard, root, copy) = cloned();
    let index = root.join(INDEXES[0]);
    fs::remove_file(&index).unwrap();
    fs::write(root.join(".env"), "SYNTHETIC_VALUE=placeholder\n").unwrap();
    fs::hard_link(root.join(".env"), &index).unwrap();
    let withheld = names(&root).unwrap();
    assert!(withheld.closed.contains(&index), "{:?}", withheld.closed);
    fs::hard_link(root.join(".env"), copy.join("other")).unwrap();
    assert!(names(&root).is_err());
}

#[test]
fn a_private_file_linked_under_an_index_name_still_refuses() {
    for name in INDEXES {
        for text in ["SYNTHETIC_VALUE=placeholder\n", "P pack-notes.pack\n"] {
            let (_guard, root, copy) = cloned();
            fs::remove_file(root.join(name)).unwrap();
            fs::write(copy.join("private"), text).unwrap();
            fs::hard_link(copy.join("private"), root.join(name)).unwrap();
            assert_eq!(
                names(&root).err().as_deref(),
                Some(LINKED_PROTECTED_REASON_CODE),
                "{name}"
            );
        }
    }
}

#[test]
fn a_key_of_one_hex_line_linked_under_a_list_name_still_refuses() {
    for name in [INDEXES[0], INDEXES[2]] {
        for length in [20, 32] {
            let (_guard, root, copy) = cloned();
            fs::write(copy.join("key"), "c3".repeat(length)).unwrap();
            fs::remove_file(root.join(name)).unwrap();
            fs::hard_link(copy.join("key"), root.join(name)).unwrap();
            assert!(names(&root).is_err(), "{name} {length}");
        }
    }
}

#[test]
fn only_the_derived_indexes_of_a_git_folder_count() {
    for name in INDEXES {
        assert!(git_object_index(name), "{name}");
        assert!(git_object_index(&format!("nested/{name}")), "{name}");
    }
    for name in [
        "objects/info/packs",
        "project.git/objects/info/packs",
        ".git/objects/info/alternates",
        ".git/objects/info/packs/more",
        ".git/info/packs",
        ".git/modules/part/objects/info/packs",
    ] {
        assert!(!git_object_index(name), "{name}");
    }
}

#[test]
fn installed_code_named_for_a_credential_does_not_use_up_the_names() {
    let base = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(base.path()).unwrap();
    let package = root.join("node_modules/pkg");
    fs::create_dir_all(&package).unwrap();
    for at in 0..=MAX_CREDENTIAL_NAMES {
        fs::create_dir(package.join(at.to_string())).unwrap();
        for (name, text) in [
            ("token.js.map", "{\"version\":3,\"sources\":[]}\n"),
            ("secret.d.ts.map", "{\n  \"version\": 3\n}\n"),
            ("credentials.proto", "// A comment.\nsyntax = \"proto3\";\n"),
        ] {
            fs::write(package.join(format!("{at}/{name}")), text).unwrap();
        }
    }
    let withheld = names(&root).unwrap();
    assert!(withheld.closed.is_empty(), "{:?}", withheld.closed);
    // Data under such a name, and the same names outside a package, are
    // withheld as before.
    fs::create_dir(root.join("notes")).unwrap();
    let kept = [
        "node_modules/pkg/credentials.json",
        "node_modules/pkg/token.map",
        "node_modules/pkg/secret.txt",
        "notes/secret.js.map",
        "notes/credentials.proto",
    ];
    for name in kept {
        fs::write(root.join(name), "synthetic\n").unwrap();
    }
    let withheld = names(&root).unwrap();
    for name in kept {
        assert!(withheld.closed.contains(&root.join(name)), "{name}");
    }
}

#[test]
fn a_secret_under_the_name_of_installed_code_is_withheld() {
    let base = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(base.path()).unwrap();
    let package = root.join("node_modules/pkg");
    fs::create_dir_all(&package).unwrap();
    // Assembled here, so that no file of this repository holds a key's header.
    let header = format!("-----{} SAMPLE KEY-----\nsynthetic\n", "BEGIN");
    let kept = [
        ("credentials.js.map", header.clone()),
        ("secret.js.map", "synthetic\n".to_owned()),
        ("token.js.map", "{\"token\": \"synthetic\"}\n".to_owned()),
        ("credentials.proto", header.clone()),
        ("secret.proto", format!("// A comment.\n{header}")),
        ("token.proto", "synthetic\n".to_owned()),
    ];
    for (name, text) in &kept {
        fs::write(package.join(name), text).unwrap();
    }
    let withheld = names(&root).unwrap();
    for (name, _) in &kept {
        assert!(withheld.closed.contains(&package.join(name)), "{name}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_box_reads_the_indexes_of_a_cloned_repository_and_never_writes_them() {
    use super::super::super::workspace_profile_tests::contained;
    use super::super::super::{existing, Input, MAC_FILES, MAC_ROOTS, WORKSPACE_CONTAINED_PROFILE};

    let (_guard, root, copy) = cloned();
    let private = tempfile::tempdir().unwrap();
    let private = fs::canonicalize(private.path()).unwrap();
    let input = Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: root.clone(),
        cwd: root.clone(),
        private_root: private,
        ..Input::default()
    };
    let profile =
        super::super::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    for name in INDEXES {
        assert!(contained(&root, &profile, &format!("cat {name}")), "{name}");
        for script in [
            format!("printf x > {name}"),
            format!("rm -f {name}"),
            format!("mv {name} notes/moved"),
        ] {
            assert!(!contained(&root, &profile, &script), "{script}");
        }
    }
    for folder in [".git/objects/info", ".git/objects"] {
        assert!(
            !contained(&root, &profile, &format!("mv {folder} notes/moved")),
            "{folder}"
        );
    }
    assert_eq!(fs::read_to_string(copy.join("index-0")).unwrap(), index(0));
    assert!(!contained(
        &root,
        &profile,
        &format!("ln {} notes/second && printf x > notes/second", INDEXES[0])
    ));
    assert!(contained(&root, &profile, "printf x > notes/new.txt"));
}
