//! The workspace profile's session inputs: sibling checkouts the manifests
//! declare, paths the user's prompts named, and the session's shared
//! temporary directory.

#[cfg(target_os = "macos")]
use super::workspace_profile_tests::contained;
use super::workspace_profile_tests::input;
use super::*;

#[test]
fn a_declared_sibling_checkout_is_readable_and_never_writable() {
    let parent = tempfile::tempdir().unwrap();
    let parent = parent.path().canonicalize().unwrap();
    let workspace = parent.join("app");
    let lib = parent.join("lib");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(lib.join("package.json"), "{}").unwrap();
    std::fs::write(
        workspace.join("package.json"),
        r#"{"dependencies":{"lib":"file:../lib"}}"#,
    )
    .unwrap();
    let workspace_text = workspace.to_string_lossy().into_owned();
    let subpath = format!("(subpath \"{}\")", lib.display());
    let off = workspace_profile::compose(&input(&workspace_text), &[], &[]).unwrap();
    assert!(
        !off.contains(&subpath),
        "without contained entry no root is derived"
    );
    let mut request = input(&workspace_text);
    request.derive_roots = true;
    let profile = workspace_profile::compose(&request, &[], &[]).unwrap();
    let reads = profile
        .lines()
        .find(|line| line.starts_with("(allow file-read* "))
        .unwrap();
    assert!(reads.contains(&subpath), "{reads}");
    assert!(profile
        .lines()
        .filter(|line| line.starts_with("(allow file-write*")
            || line.starts_with("(allow process-exec"))
        .all(|line| !line.contains(&subpath)));
}

#[test]
fn a_path_the_users_prompt_named_is_readable_and_never_writable() {
    let parent =
        std::env::temp_dir().join(format!("guard-prompted-profile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(parent.join("app")).unwrap();
    std::fs::create_dir_all(parent.join("data")).unwrap();
    std::fs::create_dir_all(parent.join(".settings")).unwrap();
    let parent = parent.canonicalize().unwrap();
    let workspace = parent.join("app");
    let data = parent.join("data");
    let workspace_text = workspace.to_string_lossy().into_owned();
    let mut request = input(&workspace_text);
    request.session_reads = vec![data.clone(), parent.join(".settings")];
    let profile = workspace_profile::compose(&request, &[], &[]).unwrap();
    let _ = std::fs::remove_dir_all(&parent);
    let subpath = format!("(subpath \"{}\")", data.display());
    let reads = profile
        .lines()
        .find(|line| line.starts_with("(allow file-read* "))
        .unwrap();
    assert!(reads.contains(&subpath), "{reads}");
    assert!(!profile.contains(".settings"));
    assert!(profile
        .lines()
        .filter(|line| line.starts_with("(allow file-write*")
            || line.starts_with("(allow process-exec"))
        .all(|line| !line.contains(&subpath)));
}

#[test]
fn the_sessions_shared_temp_directory_is_writable_and_a_foreign_one_refuses() {
    let workspace = tempfile::tempdir().unwrap();
    let workspace_text = workspace
        .path()
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let session = format!("profile-tmp-{}", std::process::id());
    let tmp = crate::contained_session_tmp::create("claude-code", &session).unwrap();
    let mut request = input(&workspace_text);
    request.session_tmp = Some(tmp.clone());
    let profile = workspace_profile::compose(&request, &[], &[]).unwrap();
    let subpath = format!("(subpath \"{}\")", tmp.display());
    assert!(profile
        .lines()
        .any(|line| line.starts_with("(allow file-write*") && line.contains(&subpath)));
    // A program a toolchain builds under `$TMPDIR` there can run.
    assert!(profile
        .lines()
        .any(|line| line.starts_with("(allow process-exec") && line.contains(&subpath)));

    let foreign = tempfile::tempdir().unwrap();
    request.session_tmp = Some(foreign.path().canonicalize().unwrap());
    assert!(workspace_profile::compose(&request, &[], &[]).is_err());
    std::fs::remove_dir_all(tmp).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn a_file_one_run_leaves_in_the_session_temp_directory_is_there_for_the_next() {
    let root = std::env::temp_dir().join(format!("guard-wp-session-tmp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("app")).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("app");
    let session = format!("seatbelt-tmp-{}", std::process::id());
    let tmp = crate::contained_session_tmp::create("claude-code", &session).unwrap();
    let mut value = input(workspace.to_str().unwrap());
    value.private_root = root.join("private");
    value.session_tmp = Some(tmp.clone());
    let profile =
        workspace_profile::compose(&value, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let note = tmp.join("notes.txt");
    let write = format!("echo kept > '{}'", note.display());
    let read = format!("grep -q kept '{}'", note.display());
    assert!(contained(&workspace, &profile, &write));
    assert!(contained(&workspace, &profile, &read));
    // Its neighbour in the temporary directory stays out of reach.
    let outside = root.join("outside.txt");
    assert!(!contained(
        &workspace,
        &profile,
        &format!("echo x > '{}'", outside.display())
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::remove_dir_all(tmp).unwrap();
}
