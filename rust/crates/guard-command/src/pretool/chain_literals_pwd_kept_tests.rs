use super::{keeps_directory, leading_cd, written_in};

/// A real folder with a plain name: the ones `tempfile` makes are hidden.
fn folder(root: &tempfile::TempDir, name: &str) -> String {
    let path = root.path().canonicalize().unwrap().join(name);
    std::fs::create_dir_all(&path).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn a_directory_kept_under_a_name_is_written_in() {
    let root = tempfile::tempdir().unwrap();
    let app = folder(&root, "app");
    for (command, expected) in [
        ("R=$(pwd); ls $R", format!("R={app}; ls $R")),
        (
            "R=\"$(pwd)\" && ls \"$R\"",
            format!("R=\"{app}\" && ls \"$R\""),
        ),
        ("R=`pwd`; ls $R", format!("R={app}; ls $R")),
    ] {
        assert_eq!(
            written_in(command, &app, None, |_| true).as_deref(),
            Some(expected.as_str()),
            "{command}"
        );
    }
    // A use that keeps nothing stays with the projection that follows.
    assert!(!keeps_directory("ls $(pwd)"));
    assert_eq!(written_in("ls $(pwd)", &app, None, |_| true), None);
}

#[test]
fn a_leading_cd_moves_the_directory_the_list_keeps() {
    let root = tempfile::tempdir().unwrap();
    let app = folder(&root, "app");
    let docs = folder(&root, "docs");
    for (command, expected) in [
        (
            format!("cd {docs}; R=$(pwd); git -C $R log -1"),
            format!("cd {docs}; R={docs}; git -C $R log -1"),
        ),
        (
            format!("cd \"{docs}\" && ls \"$PWD/notes\""),
            format!("cd \"{docs}\" && ls \"{docs}/notes\""),
        ),
    ] {
        assert_eq!(
            written_in(&command, &app, None, |_| true),
            Some(expected),
            "{command}"
        );
    }
    let home = root.path().canonicalize().unwrap();
    let home = home.to_str().unwrap();
    assert_eq!(
        written_in("cd ~/docs\nR=$(pwd); ls $R", &app, Some(home), |_| true),
        Some(format!("cd ~/docs\nR={docs}; ls $R"))
    );
    // Without a home the shell shares, `~` names a folder Guard cannot place.
    assert_eq!(
        written_in("cd ~/docs; R=$(pwd); ls $R", &app, None, |_| true),
        None
    );
}

#[test]
fn a_cd_that_may_land_elsewhere_is_not_followed() {
    let root = tempfile::tempdir().unwrap();
    let app = folder(&root, "app");
    for command in [
        format!("cd {app}/none; R=$(pwd); ls $R"),
        format!("cd {app}/../app; R=$(pwd); ls $R"),
        format!("cd {app}/.; R=$(pwd); ls $R"),
        format!("cd -P {app}; R=$(pwd); ls $R"),
        format!("cd {app} || true; R=$(pwd); ls $R"),
        format!("cd {app} | cat; R=$(pwd); ls $R"),
        format!("cd {app} & R=$(pwd); ls $R"),
        "cd docs; R=$(pwd); ls $R".to_owned(),
        "cd; R=$(pwd); ls $R".to_owned(),
        "cd -; R=$(pwd); ls $R".to_owned(),
    ] {
        assert_eq!(leading_cd(&command, Some("/home/dev")), None, "{command}");
        assert_eq!(
            written_in(&command, &app, Some("/home/dev"), |_| true),
            None,
            "{command}"
        );
    }
    // A second `cd` moves the shell before the lookup runs.
    let command = format!("cd {app}; cd /; R=$(pwd); ls $R");
    assert_eq!(written_in(&command, &app, None, |_| true), None);
}
