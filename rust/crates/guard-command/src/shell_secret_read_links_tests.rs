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
    assert!(found.unwrap().is_some_and(|path| path.ends_with(".env")));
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
        linked_secret_name(&resolved(&twin), Some(workspace.path()), Some(home.path()))
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_linked_package_file_stays_an_ordinary_read() {
    let (workspace, home) = workspace();
    let store = tempfile::tempdir().unwrap();
    fs::write(store.path().join("index.js"), "module.exports = 1;\n").unwrap();
    let modules = workspace.path().join("node_modules/pkg");
    fs::create_dir_all(&modules).unwrap();
    let file = modules.join("index.js");
    // A package manager links its store into the package tree.
    fs::hard_link(store.path().join("index.js"), &file).unwrap();
    assert!(
        linked_secret_name(&resolved(&file), Some(workspace.path()), Some(home.path()))
            .unwrap()
            .is_none()
    );
}

/// A file in a package tree is not held to the name count, so a home
/// credential at a fixed place is looked up by name.
#[test]
fn a_package_file_linked_to_a_home_credential_is_a_secret_read() {
    let (workspace, home) = workspace();
    for credential in [".cargo/credentials.toml", ".codex/auth.json"] {
        let source = home.path().join(credential);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, "synthetic\n").unwrap();
        let modules = workspace.path().join("node_modules/pkg");
        fs::create_dir_all(&modules).unwrap();
        let link = modules.join(format!("linked-{}", credential.len()));
        fs::hard_link(&source, &link).unwrap();
        let found = linked_secret_name(&resolved(&link), Some(workspace.path()), Some(home.path()));
        assert!(found.unwrap().is_some(), "{credential}");
    }
}

/// The search skips package trees, so it cannot see a credential name
/// there; a workspace file with a name the search never reached is not
/// proven ordinary.
#[test]
fn a_link_into_a_skipped_tree_is_not_proven_ordinary() {
    let (workspace, home) = workspace();
    let modules = workspace.path().join("node_modules/pkg");
    fs::create_dir_all(&modules).unwrap();
    fs::write(modules.join(".env"), "API_KEY=synthetic\n").unwrap();
    let link = workspace.path().join("notes/settings.txt");
    fs::hard_link(modules.join(".env"), &link).unwrap();
    assert!(
        linked_secret_name(&resolved(&link), Some(workspace.path()), Some(home.path())).is_err()
    );
    assert!(sensitive_path(
        "notes/settings.txt",
        Some(workspace.path()),
        Some(home.path())
    )
    .is_some());
}

/// A name outside every searched root, such as a credential store the
/// search does not know, leaves the workspace file unproven.
#[test]
fn a_link_to_a_file_outside_the_searched_roots_is_not_proven_ordinary() {
    let (workspace, home) = workspace();
    let elsewhere = tempfile::tempdir().unwrap();
    fs::write(elsewhere.path().join("credentials.db"), "synthetic\n").unwrap();
    let link = workspace.path().join("notes/data.txt");
    fs::hard_link(elsewhere.path().join("credentials.db"), &link).unwrap();
    assert!(
        linked_secret_name(&resolved(&link), Some(workspace.path()), Some(home.path())).is_err()
    );
}

/// A folder too large to search beside the credential does not hide it: the
/// names nearest the workspace root are checked first.
#[test]
fn a_large_folder_does_not_hide_a_credential_at_the_root() {
    let (workspace, home) = workspace();
    let bulk = workspace.path().join("bulk");
    fs::create_dir(&bulk).unwrap();
    for index in 0..20_100 {
        fs::write(bulk.join(format!("f{index}")), "").unwrap();
    }
    let link = workspace.path().join("notes/linked.txt");
    fs::hard_link(workspace.path().join(".env"), &link).unwrap();
    assert!(
        linked_secret_name(&resolved(&link), Some(workspace.path()), Some(home.path()))
            .unwrap()
            .is_some()
    );
    #[cfg(unix)]
    a_search_that_cannot_finish_proves_nothing(&workspace, &home);
}

/// A search that cannot finish proves no file ordinary.
#[cfg(unix)]
fn a_search_that_cannot_finish_proves_nothing(
    workspace: &tempfile::TempDir,
    home: &tempfile::TempDir,
) {
    let single = workspace.path().join("notes/plain.txt");
    fs::write(&single, "hello\n").unwrap();
    fs::hard_link(&single, workspace.path().join("notes/twin.txt")).unwrap();
    let metadata = fs::metadata(&single).unwrap();
    use std::os::unix::fs::MetadataExt;
    let files = std::collections::HashSet::from([(metadata.dev(), metadata.ino())]);
    assert!(super::any_linked_secret(
        &files,
        Some(workspace.path()),
        Some(home.path())
    ));
    assert!(!super::any_linked_secret(
        &std::collections::HashSet::new(),
        Some(workspace.path()),
        Some(home.path())
    ));
}
