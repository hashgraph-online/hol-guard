use std::ffi::OsStr;
use std::fs;

use super::{Catalog, DATA};

#[test]
fn the_shipped_catalog_parses() {
    let catalog = Catalog::parse(DATA).expect("shipped catalog");
    assert!(catalog.rules.len() >= 10);
}

#[test]
fn a_catalog_with_a_path_for_a_name_is_refused() {
    let text = r#"{"schema":"guard-rebuildable-paths.v1","description":"x","directories":[{"name":"../up"}]}"#;
    assert!(Catalog::parse(text).is_none());
    let text = r#"{"schema":"guard-rebuildable-paths.v1","description":"x","directories":[{"name":"build","beside":["a/b"]}]}"#;
    assert!(Catalog::parse(text).is_none());
}

#[test]
fn a_name_only_rule_matches_anywhere() {
    let root = tempfile::tempdir().unwrap();
    assert!(Catalog::shipped().rebuildable(root.path(), OsStr::new("node_modules")));
    assert!(!Catalog::shipped().rebuildable(root.path(), OsStr::new("notes")));
}

#[test]
fn a_target_directory_is_rebuildable_only_beside_a_cargo_manifest() {
    let root = tempfile::tempdir().unwrap();
    assert!(!Catalog::shipped().rebuildable(root.path(), OsStr::new("target")));
    fs::write(root.path().join("Cargo.toml"), "[package]\n").unwrap();
    assert!(Catalog::shipped().rebuildable(root.path(), OsStr::new("target")));
}

#[test]
fn a_virtual_environment_needs_its_config_inside() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join(".venv")).unwrap();
    assert!(!Catalog::shipped().rebuildable(root.path(), OsStr::new(".venv")));
    fs::write(root.path().join(".venv/pyvenv.cfg"), "home = /usr\n").unwrap();
    assert!(Catalog::shipped().rebuildable(root.path(), OsStr::new(".venv")));
}

#[cfg(unix)]
#[test]
fn a_link_does_not_stand_in_for_the_marker_file() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("elsewhere"), "").unwrap();
    std::os::unix::fs::symlink(
        root.path().join("elsewhere"),
        root.path().join("Cargo.toml"),
    )
    .unwrap();
    assert!(!Catalog::shipped().rebuildable(root.path(), OsStr::new("target")));
}
