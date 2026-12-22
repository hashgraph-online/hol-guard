//! An approved program stays reachable at the path a test names it with.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn bound(argv: &[String], source: &Path, destination: &Path) -> bool {
    argv.windows(3).any(|v| {
        v[0] == "--ro-bind"
            && v[1] == source.to_str().unwrap()
            && v[2] == destination.to_str().unwrap()
    })
}

fn compose(
    root: &Path,
    images: BTreeSet<PathBuf>,
    aliases: BTreeMap<PathBuf, PathBuf>,
) -> Vec<String> {
    let workspace = root.join("project");
    let helper = root.join("native-runtime");
    std::fs::write(&helper, "fixture").unwrap();
    let value = argv::compose(
        Path::new("/usr/bin/bwrap"),
        &workspace,
        &workspace,
        &helper,
        vec![helper.clone()],
        vec![],
        images,
        aliases,
        &root.join(plan::FILENAME),
        &"f".repeat(64),
        plan::DIRECTORY,
    )
    .unwrap();
    serde_json::from_value(value).unwrap()
}

#[test]
fn an_approved_program_is_bound_at_the_path_a_test_names_it_with() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let system = root.join("system");
    std::fs::create_dir_all(&system).unwrap();
    let image = system.join("dash");
    std::fs::write(&image, "fixture").unwrap();
    let spelled = root.join("bin-sh");
    symlink(&image, &spelled).unwrap();
    let workspace = root.join("project");
    std::fs::create_dir_all(&workspace).unwrap();
    let inside = workspace.join("python");
    symlink(&image, &inside).unwrap();
    let mounted = root.join("mounted");
    std::fs::create_dir_all(&mounted).unwrap();
    let covered = mounted.join("sh");
    symlink(&image, &covered).unwrap();

    let aliases = prepare::spelled_aliases(
        &[image.clone(), spelled.clone(), inside, covered],
        &workspace,
        &[],
        &[mounted],
    )
    .unwrap();
    assert_eq!(
        aliases.clone().into_iter().collect::<Vec<_>>(),
        vec![(spelled.clone(), image.clone())]
    );

    let argv = compose(&root, BTreeSet::from([image.clone()]), aliases);
    assert!(bound(&argv, &image, &spelled), "{argv:?}");
}

/// The bind source is the image the plan approved, not whatever the spelled
/// path resolves to when the sandbox is composed, and an alias whose image
/// the plan does not bind is dropped.
#[test]
fn an_alias_binds_only_the_approved_image() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let image = root.join("dash");
    let other = root.join("other");
    std::fs::write(&image, "fixture").unwrap();
    std::fs::write(&other, "fixture").unwrap();
    let spelled = root.join("bin-sh");
    symlink(&other, &spelled).unwrap();
    let stray = root.join("stray");

    let argv = compose(
        &root,
        BTreeSet::from([image.clone()]),
        BTreeMap::from([
            (spelled.clone(), image.clone()),
            (stray.clone(), other.clone()),
        ]),
    );
    assert!(bound(&argv, &image, &spelled), "{argv:?}");
    assert!(!bound(&argv, &other, &spelled), "{argv:?}");
    assert!(
        !argv.iter().any(|value| value == stray.to_str().unwrap()),
        "{argv:?}"
    );
}

/// A venv's `python` reaches the image through a system link of its own, such
/// as `python3`. That middle path has to exist in the box too.
#[test]
fn every_link_between_an_approved_path_and_its_image_is_bound() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let workspace = root.join("project");
    let system = root.join("system");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&system).unwrap();
    let image = system.join("python3.12");
    std::fs::write(&image, "fixture").unwrap();
    let middle = system.join("python3");
    symlink("python3.12", &middle).unwrap();
    let launcher = workspace.join("python");
    symlink(&middle, &launcher).unwrap();

    let aliases =
        prepare::spelled_aliases(&[launcher, image.clone()], &workspace, &[], &[]).unwrap();
    assert_eq!(
        aliases.clone().into_iter().collect::<Vec<_>>(),
        vec![(middle.clone(), image.clone())]
    );

    let argv = compose(&root, BTreeSet::from([image.clone()]), aliases);
    assert!(bound(&argv, &image, &middle), "{argv:?}");
}

/// The middle link now leads to a program nothing approved. Neither the link
/// nor that program may appear in the box.
#[test]
fn a_middle_link_to_an_unapproved_program_is_not_bound() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let workspace = root.join("project");
    let system = root.join("system");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&system).unwrap();
    let image = system.join("python3.12");
    let other = system.join("unapproved");
    std::fs::write(&image, "fixture").unwrap();
    std::fs::write(&other, "fixture").unwrap();
    let middle = system.join("python3");
    symlink(&other, &middle).unwrap();
    let launcher = workspace.join("python");
    symlink(&middle, &launcher).unwrap();

    let aliases =
        prepare::spelled_aliases(&[launcher, image.clone()], &workspace, &[], &[]).unwrap();
    let argv = compose(&root, BTreeSet::from([image]), aliases);
    for path in [&middle, &other] {
        assert!(
            !argv.iter().any(|value| value == path.to_str().unwrap()),
            "{argv:?}"
        );
    }
}

/// A project's own runtime folder was bound first and then buried under the
/// workspace bind. The launcher cannot remount a mount no path reaches, so
/// nothing under such a project started.
#[test]
fn a_runtime_folder_inside_the_workspace_is_not_buried_under_it() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let workspace = root.join("project");
    let environment = workspace.join("environment");
    let outside = root.join("runtime");
    std::fs::create_dir_all(&environment).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let value = argv::compose(
        Path::new("/usr/bin/bwrap"),
        &workspace,
        &workspace,
        &outside,
        vec![environment.clone(), outside.clone()],
        vec![],
        BTreeSet::new(),
        BTreeMap::new(),
        &root.join(plan::FILENAME),
        &"f".repeat(64),
        plan::DIRECTORY,
    )
    .unwrap();
    let argv: Vec<String> = serde_json::from_value(value).unwrap();
    assert!(!bound(&argv, &environment, &environment), "{argv:?}");
    assert!(bound(&argv, &outside, &outside), "{argv:?}");
    // Read-only through the workspace, with nothing writable laid over it.
    assert!(bound(&argv, &workspace, &workspace), "{argv:?}");
    let writable: Vec<_> = argv.windows(3).filter(|v| v[0] == "--bind").collect();
    assert!(writable.is_empty(), "{writable:?}");
}
