#![cfg(unix)]
//! Git settings kept in a tracked file. A step that changes files changes the
//! settings the steps after it run under, so the chain keeps its review.

use crate::pretool_git_session_ops::{git, Session};
use crate::pretool_git_worktree_session::evaluate_in;
use crate::pretool_git_write_then_linked_read::branches;
use std::os::unix::fs::symlink;

/// Commits `guard.inc` on `main`, then a version on `watched` that names a
/// program for Git to start and one on `enabled` that restores the index.
fn tracked_settings(label: &str) -> Session {
    let session = branches(label);
    let (home, primary) = (&session.home, &session.primary);
    let settings = primary.join("guard.inc");
    std::fs::write(&settings, "[stash]\n\tindex = false\n").unwrap();
    git(home, primary, &["add", "guard.inc"]);
    git(home, primary, &["commit", "--quiet", "-m", "settings"]);
    for (name, text) in [
        ("enabled", "[stash]\n\tindex = true\n"),
        ("watched", "[core]\n\tfsmonitor = ./tool.sh\n"),
    ] {
        git(home, primary, &["switch", "--quiet", "-c", name, "main"]);
        std::fs::write(&settings, text).unwrap();
        git(home, primary, &["commit", "--quiet", "-am", name]);
        git(home, primary, &["switch", "--quiet", "main"]);
    }
    session
}

/// The repository's own configuration, or the user's, may include the file.
#[test]
fn settings_an_earlier_step_can_change_are_not_trusted() {
    let session = tracked_settings("tracked-settings");
    let (home, primary) = (&session.home, &session.primary);
    let shown = primary.display();
    let settings = primary.join("guard.inc");
    // An entry with a link only in its index.
    let tracked = primary.join("tracked.txt");
    let text = std::fs::read(&tracked).unwrap();
    std::fs::remove_file(&tracked).unwrap();
    symlink(home.join(".ssh/id_rsa"), &tracked).unwrap();
    git(home, primary, &["add", "tracked.txt"]);
    std::fs::remove_file(&tracked).unwrap();
    std::fs::write(&tracked, [text.as_slice(), b"more\n"].concat()).unwrap();
    git(home, primary, &["stash", "--quiet"]);

    let answer = |command: &str| session.evaluate(command).minimum_action;
    let restored = format!(
        "cd {shown} && git switch enabled && git stash apply && git stash --keep-index && cat tracked.txt"
    );
    let status = format!("cd {shown} && git switch watched && git status --short");
    assert_eq!(answer(&status), "allow");
    let alone = format!("cd {shown} && git switch plain");
    git(home, primary, &["config", "include.path", "../guard.inc"]);
    let wrong: Vec<&String> = [&restored, &status]
        .into_iter()
        .filter(|command| answer(command) == "allow")
        .collect();
    // Nothing reads the configuration after a checkout that ends the command,
    // unless a step before it is still running.
    assert_eq!(answer(&alone), "allow");
    for beside in ["&", "|"] {
        session.assert_not_allow(&format!(
            "cd {shown} && git status --short {beside} git switch watched"
        ));
    }
    git(home, primary, &["config", "--unset-all", "include.path"]);
    // The user's own relative include sits beside the user's configuration,
    // which is above the work tree and may still name a file inside it.
    std::fs::write(home.join(".gitconfig-work"), "[core]\n\tabbrev = 12\n").unwrap();
    let include = |path: &str| {
        let text = format!("[include]\n\tpath = {path}\n");
        std::fs::write(home.join(".gitconfig"), text).unwrap();
    };
    include(".gitconfig-work");
    assert_eq!(answer(&status), "allow");
    let inward = settings.strip_prefix(home).unwrap().to_str().unwrap();
    for path in [settings.to_str().unwrap(), inward] {
        include(path);
        for step in [
            "switch watched",
            "reset --hard watched",
            "restore -s watched .",
        ] {
            session.assert_not_allow(&format!("cd {shown} && git {step} && git status --short"));
        }
    }
    assert!(wrong.is_empty(), "allowed: {wrong:#?}");
}

/// The user's configuration may itself be the tracked file, or sit beside it.
#[test]
fn a_user_configuration_kept_in_the_project_is_not_trusted() {
    let session = tracked_settings("tracked-user-settings");
    let (home, primary) = (&session.home, &session.primary);
    let status = format!(
        "cd {} && git switch watched && git status --short",
        primary.display()
    );
    assert_eq!(session.evaluate(&status).minimum_action, "allow");
    let linked = home.join(".gitconfig");
    symlink(primary.join("guard.inc"), &linked).unwrap();
    session.assert_not_allow(&status);
    std::fs::remove_file(&linked).unwrap();

    // `evaluate_in` takes the home directory from the path's parent.
    let beside_home = home.join("unused");
    let answer = |directory: &std::path::Path| {
        evaluate_in(&beside_home, &session.org, &status, Some(directory), true).minimum_action
    };
    for (directory, expected) in [(home.join("settings"), true), (primary.join("conf"), false)] {
        std::fs::create_dir_all(directory.join("git")).unwrap();
        let text = "[include]\n\tpath = work.inc\n";
        std::fs::write(directory.join("git/config"), text).unwrap();
        std::fs::write(directory.join("git/work.inc"), "[core]\n\tabbrev = 12\n").unwrap();
        assert_eq!(answer(&directory) == "allow", expected, "{directory:?}");
    }
    // Configuration outside the project that reaches it by an inner link.
    let outer = home.join("outer");
    std::fs::create_dir_all(outer.join("git")).unwrap();
    symlink(primary.join("guard.inc"), outer.join("git/work.inc")).unwrap();
    std::fs::write(outer.join("git/config"), "[include]\n\tpath = work.inc\n").unwrap();
    assert_ne!(answer(&outer), "allow");
}
