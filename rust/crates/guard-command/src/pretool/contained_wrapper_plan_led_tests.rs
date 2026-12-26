//! The folder a leading `cd` names for text no other reading plans.
#![cfg(unix)]

use super::{leading_cd_target, wrapper_plan};
use std::path::{Path, PathBuf};

const HOME: &str = "/home/dev";

/// A private home holding the session's repository, a sibling one, a hidden
/// repository and a plain folder. `/tmp`, not `$TMPDIR`: macOS puts the latter
/// below `/private/var`, which the path proofs judge as its own location.
struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let root = Path::new("/tmp").join(format!("guard-led-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for repository in ["projects/app", "projects/other", ".agent/state"] {
            let git = root.join(repository).join(".git");
            std::fs::create_dir_all(&git).unwrap();
            std::fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        }
        for folder in ["projects/app/web", "projects/other/web", "projects/plain"] {
            std::fs::create_dir_all(root.join(folder)).unwrap();
        }
        Self(root.canonicalize().unwrap())
    }

    fn at(&self, folder: &str) -> String {
        self.0.join(folder).to_str().unwrap().to_owned()
    }

    fn anchor(&self, command: &str) -> Option<PathBuf> {
        let app = self.at("projects/app");
        wrapper_plan(command, &app, Some(&app), self.0.to_str(), false).anchored_sibling_root
    }

    fn judged_from(&self, command: &str) -> Option<PathBuf> {
        crate::contained_box_fit::launch_root(command, &self.0.join("projects/app"), &self.0)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_directory_spelled_in_full_is_read() {
    for (command, target) in [
        ("cd /srv/app && make", "/srv/app"),
        ("  cd   /srv/app; make", "/srv/app"),
        ("cd /srv/app || exit 1", "/srv/app"),
        ("cd /srv/app\nmake", "/srv/app"),
        ("cd '/srv/my app' && make", "/srv/my app"),
        ("cd \"/srv/my app\" && make", "/srv/my app"),
        ("cd ~/app && make", "/home/dev/app"),
        ("cd /srv/caf\u{e9}/a,b && make", "/srv/caf\u{e9}/a,b"),
        // Inside quotes the shell reads these as they are written.
        ("cd \"/srv/app/[slug]\" && make", "/srv/app/[slug]"),
        ("cd '/srv/app/(group)' && make", "/srv/app/(group)"),
        ("cd \"/srv/it's a * {b}\" && make", "/srv/it's a * {b}"),
        (
            "cd '/srv/$5 `a` \\ \"b\"!' && make",
            "/srv/$5 `a` \\ \"b\"!",
        ),
    ] {
        assert_eq!(
            leading_cd_target(command, HOME),
            Some(PathBuf::from(target)),
            "{command}"
        );
    }
}

#[test]
fn a_directory_that_cannot_be_told_is_not_read() {
    for command in [
        // Neither moves the commands that follow.
        "cd /srv/app | cat",
        "cd /srv/app & make",
        // The shell, not the text, says where these lead.
        "cd /srv/link/../app && make",
        "cd $APP && make",
        "cd \"$APP\" && make",
        "cd /srv/a* && make",
        "cd /srv/$(name) && make",
        "cd '~/app' && make",
        "cd ~other/app && make",
        "cd app && make",
        "cd - && make",
        // An option or a second word changes what `cd` does.
        "cd -P /srv/app && make",
        "cd /srv/app /srv/lib && make",
        "cd /srv/app >log && make",
        // Not a `cd` at the start, or nothing after it.
        "cdx /srv/app && make",
        "make && cd /srv/app",
        "cd /srv/app",
        "cd '/srv/app",
        "cd '/srv/app'x && make",
    ] {
        assert_eq!(leading_cd_target(command, HOME), None, "{command}");
    }
}

/// What the shell still reads inside double quotes, and names that need them.
#[test]
fn a_quoted_directory_the_shell_changes_is_not_read() {
    for command in [
        "cd \"/srv/$APP\" && make",
        "cd \"/srv/`name`\" && make",
        "cd \"/srv/a\\\"b\" && make",
        "cd \"/srv/a!b\" && make",
        "cd '/srv/a\nb' && make",
        "cd '/srv/[slug]/../app' && make",
        "cd \"~/[slug]\" && make",
        "cd /srv/[slug] && make",
        "cd /srv/(group) && make",
        "cd /srv/{a,b} && make",
        "cd /srv/'[slug]' && make",
    ] {
        assert_eq!(leading_cd_target(command, HOME), None, "{command}");
    }
}

#[test]
fn text_run_whole_starts_in_the_sibling_repository_it_enters() {
    let home = Home::new("sibling");
    let other = home.at("projects/other");
    let root = Some(PathBuf::from(&other));
    for command in [
        format!("cd {other} && python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {other}/web && python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {other} && ./build.sh > build.log 2>&1; tail -5 build.log"),
        format!("cd {other}\nfor f in a b; do ./build.sh $f; done"),
        "cd ~/projects/other && python3 - <<'EOF'\nprint(1)\nEOF".to_owned(),
    ] {
        assert_eq!(home.anchor(&command), root, "{command}");
        // The hook judges the text from the folder the launch starts it in.
        assert_eq!(home.judged_from(&command), root, "{command}");
    }
}

#[test]
fn no_other_folder_becomes_the_start() {
    let home = Home::new("others");
    let body = "python3 - <<'EOF'\nprint(1)\nEOF";
    for folder in [
        // The home folder, a hidden one, and one in no repository.
        String::new(),
        ".agent/state".into(),
        "projects/plain".into(),
        // The session's own workspace needs no other start.
        "projects/app".into(),
        "projects/app/web".into(),
        "projects/missing".into(),
    ] {
        let command = format!("cd {} && {body}", home.at(&folder));
        assert_eq!(home.anchor(&command), None, "{command}");
        assert_eq!(
            home.judged_from(&command),
            Some(home.0.join("projects/app")),
            "{command}"
        );
    }
}

#[test]
fn a_peeled_directory_is_judged_from_its_repository() {
    let home = Home::new("peeled");
    let other = home.at("projects/other");
    let app = home.0.join("projects/app");
    for (command, root) in [
        (format!("cd {other} && pytest -q"), PathBuf::from(&other)),
        (
            format!("cd {other}/web && pytest -q"),
            PathBuf::from(&other),
        ),
        ("pytest -q".to_owned(), app.clone()),
        (
            format!("cd {}/web && pytest -q", app.display()),
            app.clone(),
        ),
    ] {
        assert_eq!(home.judged_from(&command), Some(root), "{command}");
    }
}
