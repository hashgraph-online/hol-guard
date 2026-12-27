// The folders here are spelled the way a POSIX shell prints them.
#![cfg(unix)]

use super::{keeps_directory, leading_cd};

/// One answer for the lookups and for the list judged where it started.
fn written_in(
    command: &str,
    cwd: &str,
    home: Option<&str>,
    allowed: impl Fn(&str) -> bool,
) -> Option<String> {
    super::written_in(command, cwd, home, &allowed, &allowed)
}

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

#[test]
fn a_list_that_outlives_a_failed_cd_is_proved_where_it_started_too() {
    let root = tempfile::tempdir().unwrap();
    let app = folder(&root, "app");
    let docs = folder(&root, "docs");
    // The starting directory's own answer is refused.
    let only_there = |body: &str| !body.contains(&app);
    for (joined, followed) in [
        ("&& R=$(pwd) && ls $R", true),
        ("&& R=$(pwd) && ls $R | head", true),
        ("; R=$(pwd); ls $R", false),
        ("\nR=$(pwd)\nls $R", false),
        ("&& R=$(pwd) && ls $R 2>&1 | head", true),
        ("&& R=$(pwd) && ls $R; ls \"$(pwd)\"", false),
    ] {
        let command = format!("cd {docs} {joined}");
        assert_eq!(
            written_in(&command, &app, None, only_there).is_some(),
            followed,
            "{command}"
        );
    }
}

/// A failed `cd` skips the assignment joined to it, so what runs next is
/// asked about without the folder that name would have held.
#[test]
fn a_name_a_failed_cd_never_sets_is_not_written_in() {
    let root = tempfile::tempdir().unwrap();
    let app = folder(&root, "app");
    let docs = folder(&root, "docs");
    for (joined, left) in [
        ("&& R=$(pwd); ls $R", "ls $R"),
        ("&& R=$(pwd) && ls $R\ncat $R/a", "cat $R/a"),
        ("&& R=$(pwd) && ls $R || rm $R/a", "rm $R/a"),
        ("&& R=$(pwd) && ls $R 2>&1; ls $R/b", "ls $R/b"),
        ("&& R=$(pwd) && printf 'ok || #' || cat $R/a", "cat $R/a"),
    ] {
        let command = format!("cd {docs} {joined}");
        let asked = std::cell::RefCell::new(Vec::new());
        let answered = super::written_in(
            &command,
            &app,
            None,
            |_| true,
            |list| {
                asked.borrow_mut().push(list.to_owned());
                false
            },
        );
        assert_eq!(answered, None, "{command}");
        assert_eq!(asked.into_inner(), [left], "{command}");
    }
}

#[test]
fn a_parent_lookup_after_a_cd_is_asked_about_by_its_own_name() {
    let root = tempfile::tempdir().unwrap();
    let docs = folder(&root, "docs");
    let parent = root.path().canonicalize().unwrap();
    let command = format!("cd {docs} && ls \"$(dirname \"$PWD\")\"");
    // The caller accepts a contained `dirname` only under that name.
    let named = |body: &str| body.starts_with("dirname ");
    assert_eq!(
        written_in(&command, "/srv/app", None, named),
        Some(format!("cd {docs} && ls \"{}\"", parent.display()))
    );
}
