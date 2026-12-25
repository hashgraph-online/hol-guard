use super::without_launchers;

#[test]
fn a_launcher_in_any_step_reads_as_the_program_behind_it() {
    for (text, read) in [
        ("nohup python3 a.py &", "python3 a.py"),
        ("nohup nice -n 5 node a.js &", "node a.js"),
        ("sleep 1; nohup node a.js", "sleep 1; node a.js"),
        ("cd docs && nohup node a.js &", "cd docs && node a.js"),
        (
            "nohup node a.js & nohup node b.js & wait",
            "node a.js ; node b.js ; wait",
        ),
        ("nohup bash run.sh a &", "bash run.sh a"),
        ("nohup python3 -c 'print(1)' &", "python3 -c 'print(1)'"),
    ] {
        assert_eq!(without_launchers(text).as_deref(), Some(read), "{text}");
    }
}

#[test]
fn a_step_that_is_not_the_program_it_looks_like_stays_unread() {
    for text in [
        "node a.js &",
        "./nohup node a.js &",
        "nohup -f npm run build &",
        "nohup cd app; node a.js",
        "nohup eval ls; node a.js",
        "nohup $RUNNER a.js &",
        "timeout 5 bash -c 'eval ls'; tail -3 README.md",
        "timeout 5 /bin/sh -c '. ./a.sh'; ls",
        "nohup \"bash\" -lc 'node a.js' &",
        "nohup zsh $SCRIPT &",
        "nohup sh &",
        "cd app && nohup node a.js & node b.js",
        "nohup python3 - <<'E' &\nprint(1)\nE",
        "echo 'nohup node a.js'",
    ] {
        assert_eq!(without_launchers(text), None, "{text}");
    }
}

/// Taking a launcher off to look for a stop reads a shell with options too.
#[test]
fn a_shell_with_options_is_read_only_to_look_for_a_stop() {
    let text = "nohup nice -n 5 bash -e run.sh &";
    assert_eq!(without_launchers(text), None);
    assert_eq!(
        super::strip(text, false).map(|read| read.text).as_deref(),
        Some("bash -e run.sh")
    );
}

/// A script behind a `cd` is opened in the folder the `cd` enters, so only a
/// `cd` that says which one lets the launch be read.
#[test]
fn a_launch_behind_a_folder_change_is_read_only_where_the_folder_is_known() {
    for text in [
        "cd docs && nohup node a.js &",
        "cd ~/app && nohup node a.js &",
        "cd $HOME/app; nohup node a.js &",
        "cd '/srv/app'; sleep 1; nohup node a.js &",
        "export CI=1; nohup node a.js &",
        "cd \"$HOME/app\" && nohup node a.js &",
        "ls || true; cd app && nohup node a.js &",
        "JAVA_HOME=/srv/java; cd ~/app && nohup node a.js &",
    ] {
        assert!(without_launchers(text).is_some(), "{text}");
    }
    for text in [
        "cd docs && nohup node ../a.js &",
        "nohup node ../a.js &",
        "cd $APP && nohup node a.js &",
        "cd - && nohup node a.js &",
        "cd a && cd b && nohup node a.js &",
        "pushd a; nohup node a.js &",
        "'cd' a; nohup node a.js &",
        "command cd a; nohup node a.js &",
        ". ./env.sh; nohup node a.js &",
        "eval \"$GO\"; nohup node a.js &",
        "export CDPATH=/srv; cd a; nohup node a.js &",
        "true || cd a && nohup node a.js &",
        "ls | cd a && nohup node a.js &",
        "cd '$HOME/app' && nohup node a.js &",
        "LC_ALL=C cd a && nohup node a.js &",
        "! cd a && nohup node a.js &",
        "{ cd a; ls; }; nohup node a.js &",
        "{ ls; cd a; }; nohup node a.js &",
        "(cd a && ls); nohup node a.js &",
        "(cd a && nohup node a.js) &",
        "go() { cd a; }; go; nohup node a.js &",
        "HOME=/srv/other; cd ~/docs && nohup node a.js &",
        "export HO\"ME\"=/srv/other; cd $HOME/docs && nohup node a.js &",
        "read HOME; cd ~/docs && nohup node a.js &",
        "nohup busybox sh a.sh &",
        "nohup /bin/busybox ash a.sh &",
    ] {
        assert_eq!(without_launchers(text), None, "{text}");
    }
}

/// An inherited `CDPATH` or another home folder moves the `cd`, and neither
/// shows in the text.
#[test]
fn a_folder_the_environment_could_move_needs_a_known_environment() {
    let folder = tempfile::tempdir().unwrap();
    let home = crate::runtime_read_paths::canonicalize_text(folder.path()).unwrap();
    std::fs::create_dir_all(home.join("project/docs")).unwrap();
    let project = home.join("project");
    let known = |folder: &str, shell_home_matches: bool, cdpath_unset: bool| {
        super::launches_from_known_folders(
            &format!("cd {folder} && nohup node a.js &"),
            crate::pretool::PathContext {
                cwd: project.to_str(),
                home_dir: home.to_str(),
                shell_home_matches,
                cdpath_unset,
                ..Default::default()
            },
        )
    };
    let absolute = crate::test_shell_paths::shell_word(&project.join("docs"));
    let absolute = absolute.as_str();
    for folder in ["docs", "./docs", "~/project", "$HOME/project"] {
        assert!(known(folder, true, true), "{folder}");
    }
    // A drive path is not a plain word here, so it keeps its review.
    assert_eq!(known(absolute, true, true), !cfg!(windows), "{absolute}");
    assert!(!known("docs", true, false));
    assert!(known("docs", false, true));
    for folder in ["~/project", "$HOME/project", "~"] {
        assert!(!known(folder, false, true), "{folder}");
        assert!(known(folder, true, false), "{folder}");
    }
    assert!(known("./docs", false, false));
    assert_eq!(known(absolute, false, false), !cfg!(windows), "{absolute}");
}

/// `timeout --odd 5 node b.js` is a launch too, only not one read here.
#[test]
fn a_launcher_that_cannot_be_read_beside_one_that_can_keeps_the_text() {
    for text in [
        "nohup node a.js; nohup -f node b.js &",
        "nohup node a.js; /usr/bin/nohup node b.js &",
        "nohup node a.js; timeout \"$T\" node b.js &",
    ] {
        assert_eq!(without_launchers(text), None, "{text}");
    }
}

#[cfg(unix)]
#[test]
fn a_folder_behind_a_link_and_two_dots_is_not_known() {
    let home = tempfile::tempdir().unwrap();
    let project = home.path().join("project");
    let elsewhere = home.path().join("elsewhere");
    for folder in [&project, &elsewhere] {
        std::fs::create_dir_all(folder.join("docs")).unwrap();
    }
    std::fs::create_dir_all(elsewhere.join("deep")).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("deep"), project.join("link")).unwrap();
    let context = crate::pretool::PathContext {
        cwd: project.to_str(),
        cdpath_unset: true,
        ..Default::default()
    };
    let known = |folder: &str| {
        super::launches_from_known_folders(&format!("cd {folder} && nohup node a.js &"), context)
    };
    assert!(!known("./link/../docs"));
    assert!(known("./docs/../docs"));
    assert!(known("./link"));
}

/// A step after the launch does not make its folder forgotten.
#[test]
fn a_later_folder_step_keeps_the_one_the_launch_ran_in() {
    let read = super::strip("cd docs && nohup node a.js & cd .", true);
    assert!(read.is_none_or(|read| read.change.is_some_and(|change| change.target == "docs")));
    let read = super::strip("cd docs && nohup node a.js; cd .", true).unwrap();
    assert_eq!(read.change.unwrap().target, "docs");
}
