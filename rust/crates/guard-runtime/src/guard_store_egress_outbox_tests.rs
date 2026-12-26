use super::*;

fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
        .status;
    assert!(status.success(), "{args:?}");
}

#[test]
fn workspace_remotes_pin_code_hosts_and_outside_repositories() {
    let root = tempfile::tempdir().unwrap();
    let root = crate::test_paths::real(root.path());
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    git(&root, &["init", "-q", "--bare", "outside.git"]);
    git(&workspace, &["init", "-q", "--bare", "inside.git"]);
    let outside = root.join("outside.git");
    let hosts = vec!["code.example.test".to_owned()];
    let https = pin(
        "https://code.example.test/example-org/app.git",
        &workspace,
        &hosts,
    )
    .unwrap();
    assert_eq!(
        https,
        PinnedRemote::https("code.example.test", "/example-org/app").unwrap()
    );
    let scp = pin(
        "git@code.example.test:example-org/app.git",
        &workspace,
        &hosts,
    )
    .unwrap();
    assert_eq!(scp, https);
    let ssh = pin(
        "ssh://git@code.example.test/example-org/app.git",
        &workspace,
        &hosts,
    )
    .unwrap();
    assert_eq!(ssh, https);
    assert!(pin(
        "git@other.example.test:example-org/app.git",
        &workspace,
        &hosts
    )
    .is_none());
    assert!(pin(
        "https://code.example.test:8443/example-org/app.git",
        &workspace,
        &hosts
    )
    .is_none());
    assert!(pin(
        "http://code.example.test/example-org/app.git",
        &workspace,
        &hosts
    )
    .is_none());
    let local = PinnedRemote::local(&outside).unwrap();
    let file = url::Url::from_file_path(&outside).unwrap();
    assert_eq!(pin(file.as_str(), &workspace, &hosts).unwrap(), local);
    // A plain path is read as one only where paths start at `/`.
    let plain = pin(outside.to_str().unwrap(), &workspace, &hosts);
    assert_eq!(plain, cfg!(unix).then_some(local));
    // Inside the workspace the box writes the repository itself.
    assert!(pin(
        workspace.join("inside.git").to_str().unwrap(),
        &workspace,
        &hosts
    )
    .is_none());
    // A directory that is no repository, and a path that is not there.
    assert!(pin(root.to_str().unwrap(), &workspace, &hosts).is_none());
    assert!(pin(
        root.join("missing.git").to_str().unwrap(),
        &workspace,
        &hosts
    )
    .is_none());
}

#[test]
fn local_remote_text_must_fit_a_quoted_git_value() {
    assert!(local_text("/srv/example/remote.git"));
    assert!(local_text("file:///srv/example/remote.git"));
    for bad in ["", "/srv/a\"b", "/srv/a\\b", "/srv/a\nb"] {
        assert!(!local_text(bad), "{bad:?}");
    }
    assert!(!local_text(&format!(
        "/{}",
        "a".repeat(MAX_LOCAL_REMOTE_BYTES)
    )));
}

#[test]
fn a_session_outbox_names_its_local_remotes() {
    let Some(_) = crate::guard_store_egress_credentials::system_git() else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let root = crate::test_paths::real(root.path());
    let workspace = root.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    git(&root, &["init", "-q", "--bare", "outside.git"]);
    let outside = root.join("outside.git").to_str().unwrap().to_owned();
    let remotes = vec![
        outside.clone(),
        outside.clone(),
        "https://code.example.test/example-org/app.git".to_owned(),
    ];
    let built = build(&root, &[7; 32], &workspace, &remotes, &[], Vec::new()).unwrap();
    let id = PinnedRemote::local(Path::new(&outside)).unwrap().id;
    assert_eq!(built.local, [(id.clone(), outside.clone()), (id, outside)]);
    clear(&root);
    assert!(!root.join(OUTBOX_DIR).exists());
}
