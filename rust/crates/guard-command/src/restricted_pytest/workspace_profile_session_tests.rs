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

/// The next session takes a spare package cache from Guard's home, so no box
/// may read one, write one or put its own in that place.
#[cfg(target_os = "macos")]
#[test]
fn a_box_cannot_reach_the_spare_package_caches() {
    let root = std::env::temp_dir().join(format!("guard-wp-spares-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::create_dir_all(root.join("guard")).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("app");
    let guard_home = root.join("guard");
    let spares = crate::contained_cache_spare::root(&guard_home);
    std::fs::create_dir_all(spares.join("spare")).unwrap();
    std::fs::write(spares.join("spare/entry"), "host").unwrap();
    let mut value = input(workspace.to_str().unwrap());
    value.private_root = root.join("private");
    value.guard_home = Some(guard_home);
    let profile =
        workspace_profile::compose(&value, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    for command in [
        format!("cat '{}'", spares.join("spare/entry").display()),
        format!("echo x > '{}'", spares.join("spare/entry").display()),
        format!("mkdir '{}'", spares.join("planted").display()),
        format!("mv '{}' taken", spares.join("spare").display()),
    ] {
        assert!(!contained(&workspace, &profile, &command), "{command}");
    }
    assert_eq!(
        std::fs::read_to_string(spares.join("spare/entry")).unwrap(),
        "host"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(target_os = "macos")]
#[test]
fn a_protected_file_cannot_be_staged_in_the_session_temp_directory_and_moved_in() {
    let root = std::env::temp_dir().join(format!("guard-wp-staged-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("app")).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("app");
    let session = format!("seatbelt-staged-{}", std::process::id());
    let tmp = crate::contained_session_tmp::create("claude-code", &session).unwrap();
    let mut value = input(workspace.to_str().unwrap());
    value.private_root = root.join("private");
    value.session_tmp = Some(tmp.clone());
    let profile =
        workspace_profile::compose(&value, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let stage = tmp.join("stage");
    // An ordinary file staged there still moves in.
    let ordinary = format!(
        "mkdir -p '{stage}' && echo x > '{stage}/notes.txt' && mv '{stage}' '{ws}/moved'",
        stage = stage.display(),
        ws = workspace.display()
    );
    assert!(contained(&workspace, &profile, &ordinary));
    // An instruction file or a hooks directory cannot even be created there.
    for name in [
        "AGENTS.md",
        ".git/hooks/pre-commit",
        ".claude/settings.json",
    ] {
        let staged = format!(
            "mkdir -p \"$(dirname '{stage}/{name}')\" && echo x > '{stage}/{name}'",
            stage = stage.display()
        );
        assert!(!contained(&workspace, &profile, &staged), "{name}");
    }
    let renamed = format!(
        "mkdir -p '{stage}' && echo x > '{stage}/draft' && mv '{stage}/draft' '{stage}/AGENTS.md'",
        stage = stage.display()
    );
    assert!(!contained(&workspace, &profile, &renamed));
    assert!(!workspace.join("moved/AGENTS.md").exists());
    let _ = std::fs::remove_dir_all(&root);
    std::fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn a_guard_home_inside_the_workspace_is_never_read_or_written() {
    let parent = tempfile::tempdir().unwrap();
    let workspace = parent.path().canonicalize().unwrap().join("app");
    let guard_home = workspace.join("state/guard");
    std::fs::create_dir_all(&guard_home).unwrap();
    let workspace_text = workspace.to_string_lossy().into_owned();
    let rule = format!(
        "(deny file-read* file-write* (subpath \"{}\"))",
        guard_home.display()
    );
    let mut request = input(&workspace_text);
    let outside = parent
        .path()
        .canonicalize()
        .unwrap()
        .join("guard-elsewhere");
    request.guard_home = Some(outside.clone());
    let profile = workspace_profile::compose(&request, &[], &[]).unwrap();
    // A home outside the workspace is closed by its own rule (GSB-T121).
    let elsewhere = format!(
        "(deny file-read* file-write* (subpath \"{}\"))",
        outside.display()
    );
    assert!(profile.contains(&elsewhere), "{profile}");
    request.guard_home = Some(guard_home);
    let profile = workspace_profile::compose(&request, &[], &[]).unwrap();
    let last = profile
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap();
    assert!(last.starts_with(&rule[..rule.len() - 1]), "{last}");
}

#[cfg(target_os = "macos")]
#[test]
fn a_box_reads_the_system_pythons_packages_and_cannot_change_them() {
    let sites = super::user_site::homebrew_sites();
    let Some(site) = sites.first() else {
        return;
    };
    let workspace = tempfile::tempdir().unwrap();
    let workspace = workspace.path().canonicalize().unwrap();
    let request = input(&workspace.to_string_lossy());
    let profile =
        workspace_profile::compose(&request, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
    let site = site.display();
    assert!(contained(&workspace, &profile, &format!("ls '{site}'")));
    let planted = format!("{site}/guard-box-probe.pth");
    assert!(!contained(
        &workspace,
        &profile,
        &format!(": > '{planted}'")
    ));
    assert!(!Path::new(&planted).exists());
}

#[test]
fn a_workspace_run_is_granted_no_other_user_site() {
    let workspace = tempfile::tempdir().unwrap();
    let mut request = input(&workspace.path().to_string_lossy());
    request.user_site_root = Some(std::path::PathBuf::from("/private"));
    assert!(workspace_profile::compose(&request, &[], &[]).is_err());
}
