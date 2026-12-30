use super::own_folder;
use crate::contained_box_fit::{launch_root, whole_text_folder};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// A folder below `/tmp` with a home, the session's project in it, and the
/// folders a command may enter.
struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Self {
        let root = Path::new("/tmp").join(format!("guard-entered-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for folder in [
            "home/app/.git",
            "home/plain",
            "repro/data",
            "open/inner",
            ".state/kept",
            "clone/.git",
            "clone/docs",
            "claude-1/project/session/notes",
        ] {
            let mut at = root.clone();
            for part in Path::new(folder) {
                at.push(part);
                std::fs::create_dir_all(&at).unwrap();
                mode_of(&at, 0o755);
            }
        }
        let root = root.canonicalize().unwrap();
        mode_of(&root, 0o755);
        mode_of(&root.join("open"), 0o777);
        std::os::unix::fs::symlink(root.join("home"), root.join("to-home")).unwrap();
        std::os::unix::fs::symlink(root.join("repro"), root.join("to-repro")).unwrap();
        Self(root)
    }

    fn at(&self, folder: &str) -> PathBuf {
        self.0.join(folder)
    }

    fn entered(&self, folder: &str) -> Option<PathBuf> {
        own_folder(&self.at(folder), self.at("home").to_str().unwrap())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mode_of(folder: &Path, mode: u32) {
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn only_the_users_own_folder_is_taken_and_never_one_above_it() {
    let place = Place::new("own");
    for (folder, root) in [
        ("repro", "repro"),
        ("repro/data", "repro/data"),
        // A link counts as the folder it leads to.
        ("to-repro", "repro"),
        ("claude-1/project/session", "claude-1/project/session"),
        (
            "claude-1/project/session/notes",
            "claude-1/project/session/notes",
        ),
    ] {
        assert_eq!(place.entered(folder), Some(place.at(root)), "{folder}");
    }
    for folder in [
        "missing",
        // Another user may change these.
        "open",
        "open/inner",
        ".state",
        ".state/kept",
        // A repository is rooted by the rule for repositories.
        "clone",
        "clone/docs",
        "home",
        "home/plain",
        "to-home",
        // The first holds the home folder, the others every session's files.
        "",
        "claude-1",
        "claude-1/project",
    ] {
        assert_eq!(place.entered(folder), None, "{folder}");
    }
    let home = place.at("home");
    for folder in ["/", "/tmp", "/private/tmp", "/usr/bin", "/etc"] {
        assert_eq!(
            own_folder(Path::new(folder), home.to_str().unwrap()),
            None,
            "{folder}"
        );
    }
}

/// The hook judges the command from the folder the launch starts it in.
#[test]
fn the_check_and_the_launch_name_the_same_folder() {
    let place = Place::new("same");
    let (session, home) = (place.at("home/app"), place.at("home"));
    let folder = place.at("repro");
    let at = folder.display();
    for command in [
        format!("cd {at} && cat notes.md"),
        format!("cd {at}; python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {at} && python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {at} && for f in a b; do cat $f; done"),
        format!("cd {at}\npython3 - <<'EOF' | tail -3\nprint(1)\nEOF"),
        format!("cd {at} && sort names.txt > sorted.txt"),
    ] {
        assert_eq!(
            launch_root(&command, &session, &home),
            Some(folder.clone()),
            "{command}"
        );
        // A `cd` to the root itself may be taken off instead, and the launch
        // asks about the rest from there. No other folder is ever named.
        let whole = whole_text_folder(&command, &session, &home);
        assert!(whole.is_none_or(|root| root == folder), "{command}");
    }
    let open = place.at("open");
    for command in [
        format!("cd {} && cat notes.md", open.display()),
        // The next step runs whether or not the `cd` did.
        format!("cd {at}\nnode {at}/steps.mjs"),
        format!("cd {at}; node steps.mjs"),
        format!("cd {at} || node {at}/steps.mjs"),
        format!("cd {at} || python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {at}\npython3 steps.py <<'EOF'\n1\nEOF"),
        format!("cd {at}\nnode - <<'EOF'\n1\nEOF"),
    ] {
        assert_eq!(
            launch_root(&command, &session, &home),
            Some(session.clone()),
            "{command}"
        );
    }
}
