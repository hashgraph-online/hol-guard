use super::*;

const TAG: &str = "guard-run:0123456789abcdef0123456789abcdef";

fn tagged_input(workspace: &Path, private_root: &Path) -> Input {
    Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        workspace: workspace.to_path_buf(),
        cwd: workspace.to_path_buf(),
        private_root: private_root.to_path_buf(),
        denial_tag: Some(TAG.into()),
        ..Input::default()
    }
}

fn scratch(name: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!("guard-wp-tag-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("workspace")).unwrap();
    std::fs::create_dir_all(root.join("private")).unwrap();
    let root = root.canonicalize().unwrap();
    (root.join("workspace"), root.join("private"))
}

#[test]
fn every_deny_rule_of_a_workspace_profile_names_the_run() {
    let (workspace, private) = scratch("rules");
    let profile =
        workspace_profile::compose(&tagged_input(&workspace, &private), &[], &[]).unwrap();
    let message = format!("(with message \"{TAG}\"))");
    let denies: Vec<&str> = profile
        .lines()
        .filter(|line| line.starts_with("(deny "))
        .collect();
    assert!(denies.len() > 2);
    for line in denies {
        assert!(line.ends_with(&message), "{line}");
    }
    assert!(profile
        .lines()
        .any(|line| line == format!("(deny default {message}")));
    let untagged = Input {
        denial_tag: None,
        ..tagged_input(&workspace, &private)
    };
    assert!(!workspace_profile::compose(&untagged, &[], &[])
        .unwrap()
        .contains("with message"));
    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn a_malformed_tag_fails_the_profile() {
    let (workspace, private) = scratch("malformed");
    let input = Input {
        denial_tag: Some("guard-run:\") (allow default".into()),
        ..tagged_input(&workspace, &private)
    };
    assert!(workspace_profile::compose(&input, &[], &[]).is_err());
    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}

/// The tagged profile still compiles and still denies.
#[cfg(target_os = "macos")]
#[test]
fn a_tagged_profile_runs_and_denies_as_before() {
    let (workspace, private) = scratch("run");
    let profile = workspace_profile::compose(
        &tagged_input(&workspace, &private),
        &existing(MAC_ROOTS),
        &existing(MAC_FILES),
    )
    .unwrap();
    let run = |script: &str| {
        std::process::Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .args(["/bin/sh", "-c", script])
            .current_dir(&workspace)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(run("echo kept > inside.txt"));
    let outside = workspace.parent().unwrap().join("outside.txt");
    assert!(!run(&format!("echo lost > {}", outside.display())));
    assert!(!outside.exists());
    let _ = std::fs::remove_dir_all(workspace.parent().unwrap());
}
