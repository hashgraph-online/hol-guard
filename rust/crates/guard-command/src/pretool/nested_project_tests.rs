use super::nested_project;
use crate::contained_box_fit::{box_root, launch_root};
use std::path::{Path, PathBuf};

const BODY: &str = "python3 - <<'EOF'\nprint(1)\nEOF";

/// A private home with a folder that holds projects and is none itself.
/// `/tmp`, not `$TMPDIR`: macOS puts the latter below `/private/var`.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let root = Path::new("/tmp").join(format!("guard-nested-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = Self(root);
        for repository in ["work/app", "work/other", "work/app/vendor/lib"] {
            home.repository(repository);
        }
        for folder in ["work/app/web", "work/other/web", "work/plain"] {
            std::fs::create_dir_all(home.0.join(folder)).unwrap();
        }
        std::fs::write(home.0.join("work/other/.env"), "").unwrap();
        Self(home.keep().canonicalize().unwrap())
    }

    fn keep(self) -> PathBuf {
        let path = self.0.clone();
        std::mem::forget(self);
        path
    }

    fn repository(&self, at: &str) {
        let git = self.0.join(at).join(".git");
        std::fs::create_dir_all(&git).unwrap();
        std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
    }

    fn at(&self, folder: &str) -> String {
        self.0.join(folder).to_str().unwrap().to_owned()
    }

    fn found(&self, command: &str) -> Option<PathBuf> {
        nested_project(command, &self.0.join("work"), self.0.to_str().unwrap())
    }

    /// The command keeps the session folder, in the hook and at the launch.
    fn keeps_the_session_folder(&self, command: &str) {
        let work = self.0.join("work");
        assert_eq!(self.found(command), None, "{command}");
        assert_eq!(box_root(command, &work, &self.0), work, "{command}");
        if let Some(judged) = launch_root(command, &work, &self.0) {
            assert_eq!(judged, work, "{command}");
        }
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_entered_project_roots_the_run() {
    let home = Home::new("entered");
    let (app, work) = (home.at("work/app"), home.0.join("work"));
    let lib = home.at("work/app/vendor/lib");
    for (command, root) in [
        (format!("cd {app} && {BODY}"), &app),
        (format!("cd {app}/web && {BODY}"), &app),
        (format!("cd ~/work/app && {BODY}"), &app),
        (format!("cd {app}; {BODY}"), &app),
        (
            format!("cd {app} && cat {app}/web/a.txt > ./out.txt; {BODY}"),
            &app,
        ),
        (format!("cd {app}/web && cat ../a.txt; {BODY}"), &app),
        (
            format!("cd {app} && ls /usr/share $HOME/work/app; {BODY}"),
            &app,
        ),
        // The nearest repository, as from a session opened there.
        (format!("cd {lib} && {BODY}"), &lib),
    ] {
        let root = PathBuf::from(root);
        assert_eq!(home.found(&command), Some(root.clone()), "{command}");
        // The hook judges the text from the folder the launch starts it in.
        assert_eq!(
            launch_root(&command, &work, &home.0),
            Some(root.clone()),
            "{command}"
        );
        assert_eq!(box_root(&command, &work, &home.0), root, "{command}");
    }
}

/// The launch peels a `cd` to the project itself and asks again from there,
/// and a blank in the project's own name is no other place.
#[test]
fn a_peeled_cd_roots_the_box_in_the_project_it_enters() {
    let home = Home::new("peeled");
    home.repository("work/my app");
    let work = home.0.join("work");
    for (command, root) in [
        (
            format!("cd {} && cat package.json", home.at("work/app")),
            home.0.join("work/app"),
        ),
        (
            format!("cd '{}' && {BODY}", home.at("work/my app")),
            home.0.join("work/my app"),
        ),
    ] {
        assert_eq!(home.found(&command), Some(root.clone()), "{command}");
        assert_eq!(box_root(&command, &work, &home.0), root, "{command}");
        assert_eq!(
            launch_root(&command, &work, &home.0),
            Some(root),
            "{command}"
        );
    }
}

#[test]
fn a_named_place_outside_the_project_keeps_the_session_folder() {
    let home = Home::new("named");
    let (app, other, work) = (home.at("work/app"), home.at("work/other"), home.at("work"));
    std::os::unix::fs::symlink(&other, home.0.join("work/app/link")).unwrap();
    for rest in [
        format!("echo x > {other}/a.txt"),
        "echo x > ../other/a.txt".to_owned(),
        format!("cat {other}/.env"),
        "cat ~/work/other/.env".to_owned(),
        "cat $HOME/work/other/.env".to_owned(),
        "cat \"${HOME}/work/other/.env\"".to_owned(),
        format!("tool --out={other}/a.txt"),
        "cat link/.env".to_owned(),
        "cat ../oth*/.env".to_owned(),
        format!("cat {app}*/.env"),
        "cat \"$(pwd)/../other/.env\"".to_owned(),
        format!("ls {work}"),
        // A name with a blank in it is one name.
        "cat '../app notes/README.md'".to_owned(),
        format!("cat \"{app} notes/README.md\""),
        "ls ~".to_owned(),
        // `cd` out again.
        "cd .. && ls other".to_owned(),
        format!("cd {other} && ls"),
        "cd - && ls other".to_owned(),
    ] {
        home.keeps_the_session_folder(&format!("cd {app} && {rest}; {BODY}"));
    }
}

#[test]
fn a_session_folder_that_is_a_project_or_lies_in_one_keeps_its_root() {
    let markers = [".git", "package.json", "pyproject.toml", "Cargo.toml"];
    for (index, marker) in markers.iter().enumerate() {
        for at in ["work", ""] {
            let home = Home::new(&format!("marked-{index}-{}", at.len()));
            let command = format!("cd {} && {BODY}", home.at("work/app"));
            assert!(home.found(&command).is_some());
            std::fs::write(home.0.join(at).join(marker), "").unwrap();
            home.keeps_the_session_folder(&command);
        }
    }
    let home = Home::new("bare");
    for name in ["HEAD", "objects", "refs"] {
        std::fs::create_dir(home.0.join("work").join(name)).unwrap();
    }
    home.keeps_the_session_folder(&format!("cd {} && {BODY}", home.at("work/app")));
}

#[test]
fn a_folder_that_is_no_visible_project_keeps_the_session_folder() {
    let home = Home::new("other-folders");
    home.repository("work/.state/tool");
    home.repository("work/app/.trees/fix");
    for folder in [
        "work",
        "work/plain",
        "work/missing",
        "work/.state/tool",
        "work/app/.trees/fix",
        "work/app/.git",
    ] {
        home.keeps_the_session_folder(&format!("cd {} && {BODY}", home.at(folder)));
    }
    // The project is judged and run in its full spelling (`nested_spelling`),
    // so the short one on its own names none.
    home.keeps_the_session_folder(&format!("cd app && {BODY}"));
}

/// A session open on the home folder has no sandbox of its own to narrow.
#[test]
fn the_home_folder_is_not_narrowed() {
    let home = Home::new("home");
    let command = format!("cd {} && {BODY}", home.at("work/app"));
    assert_eq!(
        nested_project(&command, &home.0, home.0.to_str().unwrap()),
        None
    );
}

#[test]
fn a_repository_of_another_account_keeps_the_session_folder() {
    if !nix::unistd::getuid().is_root() {
        return; // Only root can hand a folder to another account.
    }
    let home = Home::new("owner");
    let app = home.at("work/app");
    std::os::unix::fs::chown(&app, Some(1), None).unwrap();
    home.keeps_the_session_folder(&format!("cd {app} && {BODY}"));
}
