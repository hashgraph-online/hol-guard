//! A worktree that links single `node_modules` entries to another checkout's
//! install, rather than linking the whole directory, still runs that install.
//! The link has to land on `<dir>/node_modules/<package>`, and the release it
//! reaches still has to match the declared range and this workspace's lockfile.

use std::os::unix::fs::symlink;

use super::*;

/// The accepted eslint workspace with `node_modules/eslint` moved to `target`
/// inside a second checkout and replaced by a link to it.
fn linked(target: &str) -> (TempDir, TempDir, PackageIntent) {
    let dir = workspace();
    let root = dir.path();
    let main = TempDir::new().unwrap();
    let installed = main.path().join(target);
    fs::create_dir_all(installed.parent().unwrap()).unwrap();
    fs::rename(root.join("node_modules/eslint"), &installed).unwrap();
    symlink(&installed, root.join("node_modules/eslint")).unwrap();
    let value = intent(root);
    (dir, main, value)
}

#[test]
fn an_entry_linked_to_another_checkouts_install_is_routine() {
    let (_dir, _main, value) = linked("node_modules/eslint");
    assert!(routine_local_runner(&value));
}

#[test]
fn an_entry_linked_outside_any_node_modules_is_not_contained() {
    // A link to a workspace package's source directory is not an install.
    let (_dir, _main, value) = linked("packages/eslint");
    assert!(!routine_local_runner(&value));
}

#[test]
fn an_entry_linked_to_another_package_name_is_not_contained() {
    let (_dir, _main, value) = linked("node_modules/eslint-fork");
    assert!(!routine_local_runner(&value));
}

#[test]
fn a_linked_install_must_still_hold_the_locked_release() {
    let (dir, _main, value) = linked("node_modules/eslint");
    write(
        &dir.path().join("node_modules/eslint/package.json"),
        r#"{"name": "eslint", "version": "9.2.0"}"#,
    );
    assert!(!routine_local_runner(&value));
}

#[test]
fn a_scoped_install_root_takes_both_name_components() {
    let base = Path::new("/srv/main/node_modules");
    assert!(super::super::routine_local_runner::linked_install(
        &base.join("@hapi/lab"),
        "@hapi/lab"
    ));
    assert!(!super::super::routine_local_runner::linked_install(
        &base.join("lab"),
        "@hapi/lab"
    ));
    assert!(!super::super::routine_local_runner::linked_install(
        Path::new("/srv/main/vendor/@hapi/lab"),
        "@hapi/lab"
    ));
}
