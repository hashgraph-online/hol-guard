use super::super::*;
use super::rules;

fn marked(guard_home: &str, marker: Option<&str>, sentinel: Option<&str>) -> Input {
    Input {
        profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
        guard_home: Some(PathBuf::from(guard_home)),
        box_marker: marker.map(PathBuf::from),
        box_sentinel: sentinel.map(PathBuf::from),
        ..Input::default()
    }
}

#[test]
fn a_run_with_marks_gets_one_allow_and_one_deny_and_one_without_gets_none() {
    let input = marked("/g", Some("/g/runs/a.marker"), Some("/g/runs/a.sentinel"));
    assert_eq!(
        rules(&input).unwrap(),
        [
            "(allow file-read-data (literal \"/g/runs/a.marker\"))",
            "(deny file-read-data (literal \"/g/runs/a.sentinel\"))",
        ]
    );
    assert!(rules(&marked("/g", None, None)).unwrap().is_empty());
}

#[test]
fn marks_outside_the_guard_home_or_apart_or_alone_are_refused() {
    for (marker, sentinel) in [
        (Some("/g/runs/a.marker"), None),
        (None, Some("/g/runs/a.sentinel")),
        (Some("/w/a.marker"), Some("/w/a.sentinel")),
        (Some("/g/runs/a.marker"), Some("/g/other/a.sentinel")),
        (Some("/g/runs/a"), Some("/g/runs/a")),
        (Some("/g/runs/../a.marker"), Some("/g/runs/../a.sentinel")),
        (Some("g/runs/a.marker"), Some("g/runs/a.sentinel")),
    ] {
        assert!(
            rules(&marked("/g", marker, sentinel)).is_err(),
            "{marker:?} {sentinel:?}"
        );
    }
    let mut homeless = marked("/g", Some("/g/runs/a.marker"), Some("/g/runs/a.sentinel"));
    homeless.guard_home = None;
    assert!(rules(&homeless).is_err());
}

/// In a real box the marker reads and the sentinel does not, with the Guard
/// home outside the workspace and inside it, where the home's own denial
/// comes before the marks.
#[cfg(target_os = "macos")]
#[test]
fn a_box_reads_its_marker_and_not_its_sentinel() {
    let root = std::env::temp_dir().join(format!("guard-wp-marks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("ws/.guard/runs")).unwrap();
    std::fs::create_dir_all(root.join("home/runs")).unwrap();
    std::fs::create_dir_all(root.join("private/tmp")).unwrap();
    let root = root.canonicalize().unwrap();
    let workspace = root.join("ws");
    for guard_home in [root.join("home"), workspace.join(".guard")] {
        let marker = guard_home.join("runs/a.marker");
        let sentinel = guard_home.join("runs/a.sentinel");
        std::fs::write(&marker, b"").unwrap();
        std::fs::write(&sentinel, b"").unwrap();
        let input = Input {
            profile_version: WORKSPACE_CONTAINED_PROFILE.into(),
            workspace: workspace.clone(),
            cwd: workspace.clone(),
            private_root: root.join("private"),
            command: vec!["/bin/sh".into(), "-c".into(), "cat".into()],
            guard_home: Some(guard_home.clone()),
            box_marker: Some(marker.clone()),
            box_sentinel: Some(sentinel.clone()),
            ..Input::default()
        };
        let profile =
            workspace_profile::compose(&input, &existing(MAC_ROOTS), &existing(MAC_FILES)).unwrap();
        let reads = |path: &Path| {
            std::process::Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&profile)
                .arg("/bin/cat")
                .arg(path)
                .current_dir(&workspace)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        assert!(reads(&marker), "{}", guard_home.display());
        assert!(!reads(&sentinel), "{}", guard_home.display());
    }
    let _ = std::fs::remove_dir_all(&root);
}
