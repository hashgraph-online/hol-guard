use super::linked_secret_name;
use crate::shell_secret_read_support::sensitive_path;
use std::fs;
use std::path::Path;

fn workspace() -> (tempfile::TempDir, tempfile::TempDir) {
    let workspace = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    fs::write(workspace.path().join(".env"), "API_KEY=synthetic\n").unwrap();
    fs::create_dir(workspace.path().join("notes")).unwrap();
    (workspace, home)
}

fn resolved(path: &Path) -> std::path::PathBuf {
    path.canonicalize().unwrap()
}

#[test]
fn a_hard_link_to_the_workspace_env_is_a_secret_read() {
    let (workspace, home) = workspace();
    let link = workspace.path().join("notes/linked.txt");
    fs::hard_link(workspace.path().join(".env"), &link).unwrap();
    let found = linked_secret_name(&resolved(&link), Some(workspace.path()), Some(home.path()));
    assert!(found.is_some_and(|path| path.ends_with(".env")));
    assert!(sensitive_path(
        "notes/linked.txt",
        Some(workspace.path()),
        Some(home.path())
    )
    .is_some());
}

#[test]
fn a_hard_link_to_a_home_key_is_a_secret_read() {
    let (workspace, home) = workspace();
    fs::create_dir(home.path().join(".ssh")).unwrap();
    fs::write(home.path().join(".ssh/id_ed25519"), "synthetic key\n").unwrap();
    let link = workspace.path().join("notes/key.txt");
    fs::hard_link(home.path().join(".ssh/id_ed25519"), &link).unwrap();
    assert!(sensitive_path("notes/key.txt", Some(workspace.path()), Some(home.path())).is_some());
}

#[test]
fn an_ordinary_file_stays_an_ordinary_read() {
    let (workspace, home) = workspace();
    let single = workspace.path().join("notes/plain.txt");
    fs::write(&single, "hello\n").unwrap();
    assert!(sensitive_path("notes/plain.txt", Some(workspace.path()), Some(home.path())).is_none());
    // Two ordinary names of one file are not a credential either.
    let twin = workspace.path().join("notes/twin.txt");
    fs::hard_link(&single, &twin).unwrap();
    assert!(
        linked_secret_name(&resolved(&twin), Some(workspace.path()), Some(home.path())).is_none()
    );
}

#[test]
fn package_trees_are_not_searched() {
    let (workspace, home) = workspace();
    let modules = workspace.path().join("node_modules/pkg");
    fs::create_dir_all(&modules).unwrap();
    fs::write(modules.join("index.js"), "module.exports = 1;\n").unwrap();
    let link = workspace.path().join("notes/index.js");
    fs::hard_link(modules.join("index.js"), &link).unwrap();
    // A credential name inside the skipped tree is not looked at.
    fs::write(modules.join(".env"), "API_KEY=synthetic\n").unwrap();
    assert!(
        linked_secret_name(&resolved(&link), Some(workspace.path()), Some(home.path())).is_none()
    );
}
