use super::{lies_apart, no_checkout_around, worktrees_around, MAX_WORKTREES};
use crate::pretool::git_session_directory::test_home::Home;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

fn around(session: &Path) -> Option<Vec<PathBuf>> {
    let mut roots = worktrees_around(session, &fs::canonicalize(session).unwrap())?;
    roots.sort();
    roots.dedup();
    Some(roots)
}

#[test]
fn a_folder_that_is_or_may_be_a_repository_is_a_checkout() {
    let home = Home::new("no-checkout");
    let folder = home.at(".local/lib");
    assert!(no_checkout_around(&folder));
    assert!(!no_checkout_around(Path::new("relative")));
    for marker in ["home/.git", "home/HEAD", "home/.local/.git", "HEAD"] {
        let marker = home.0.join(marker);
        fs::write(&marker, "").unwrap();
        assert!(!no_checkout_around(&folder), "{}", marker.display());
        fs::remove_file(&marker).unwrap();
        // A link that leads nowhere is still something Git would look at.
        symlink("missing", &marker).unwrap();
        assert!(!no_checkout_around(&folder), "{}", marker.display());
        fs::remove_file(&marker).unwrap();
    }
    assert!(no_checkout_around(&folder));
}

#[test]
fn a_folder_that_cannot_be_looked_into_is_a_checkout() {
    let home = Home::new("unreadable");
    let folder = home.at(".local/lib");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::symlink_metadata(folder.join(".git"))
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    let answer = no_checkout_around(&folder);
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    // An administrator can look into any folder.
    assert_eq!(answer, readable);
}

#[test]
fn every_worktree_is_found_from_the_main_one_and_from_a_linked_one() {
    let home = Home::new("every-worktree");
    let first = home.linked_worktree("app", "first");
    let second = home.linked_worktree("app", "nested/second");
    let mut all = vec![home.at("app"), first.clone(), second];
    all.sort();
    assert_eq!(around(&home.at("app/src")), Some(all.clone()));
    assert_eq!(around(&first), Some(all));
}

#[test]
fn worktrees_that_cannot_all_be_told_are_unknown() {
    let home = Home::new("unknown");
    assert_eq!(around(&home.at(".local/lib")), None, "no repository");
    let git = home.at("app/.git");
    let session = home.at("app");
    let known = |label: &str, expected: bool| {
        assert_eq!(around(&session).is_some(), expected, "{label}");
    };
    known("plain", true);
    for text in [
        "[core]\n\tworktree = ../elsewhere\n",
        "[extensions]\n\tWorktreeConfig = true\n",
        "[Include]\n\tpath = other\n",
    ] {
        fs::write(git.join("config"), text).unwrap();
        known(text, false);
    }
    fs::remove_file(git.join("config")).unwrap();
    known("no configuration", false);
    fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
    for name in ["config.worktree", "commondir", "worktrees"] {
        fs::write(git.join(name), "").unwrap();
        known(name, false);
        fs::remove_file(git.join(name)).unwrap();
    }
    known("plain again", true);
    // A worktree that is no longer where it was registered.
    let linked = home.linked_worktree("app", "linked");
    known("linked", true);
    let moved = home.at("moved");
    fs::rename(&linked, &moved).unwrap();
    known("moved", false);
    home.folder("linked");
    known("moved, and another folder in its place", false);
    fs::remove_dir(&linked).unwrap();
    fs::rename(&moved, &linked).unwrap();
    known("moved back", true);
    fs::remove_file(git.join("worktrees/linked/gitdir")).unwrap();
    known("no record of where", false);
}

#[test]
fn more_worktrees_than_the_limit_are_unknown() {
    let home = Home::new("many");
    for index in 0..=MAX_WORKTREES {
        home.linked_worktree("app", &format!("many-{index}"));
        if index + 1 == MAX_WORKTREES {
            assert!(around(&home.at("app")).is_some());
        }
    }
    assert_eq!(around(&home.at("app")), None);
}

#[test]
fn a_marker_that_is_a_link_or_a_stray_file_is_unknown() {
    let home = Home::new("marker");
    let git = home.at("app/.git");
    let elsewhere = home.at("stored");
    fs::rename(&git, &elsewhere).unwrap();
    symlink(&elsewhere, &git).unwrap();
    assert_eq!(around(&home.at("app")), None);
    fs::remove_file(&git).unwrap();
    fs::write(&git, format!("gitdir: {}\n", elsewhere.display())).unwrap();
    assert_eq!(around(&home.at("app")), None);
}

#[test]
fn folders_lie_apart_only_when_neither_holds_the_other() {
    let home = Home::new("apart");
    let library = home.at(".local/lib");
    let app = home.at("app");
    assert!(lies_apart(&library, &app));
    assert!(!lies_apart(&app, &app));
    assert!(!lies_apart(&app.join("lib"), &app));
    assert!(!lies_apart(&home.path(), &app));
    let link = home.at("app-link");
    symlink(&app, &link).unwrap();
    assert!(!lies_apart(&app.join("lib"), &link));
    assert!(!lies_apart(&link.join("lib"), &app));
    assert!(!lies_apart(&home.at("missing"), &app));
    // Another case is the same folder where the disk ignores case.
    let shouted = home.at("APP/lib");
    assert!(!lies_apart(&shouted, &app));
}
