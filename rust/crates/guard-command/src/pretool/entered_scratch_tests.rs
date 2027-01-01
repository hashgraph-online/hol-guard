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
            "hol-guard-sessions-1/session-a",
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

    /// The folder as a command spells it, below `/tmp`.
    fn written(&self) -> String {
        format!("/tmp/{}", self.0.file_name().unwrap().to_str().unwrap())
    }

    fn at(&self, folder: &str) -> PathBuf {
        self.0.join(folder)
    }

    fn entered(&self, folder: &str) -> Option<PathBuf> {
        own_folder(&self.at(folder), self.at("home").to_str().unwrap())
    }
}

fn only_the_runtime_launches(place: &Place, command: &str) -> bool {
    let home = place.at("home");
    let home = home.to_str().unwrap();
    crate::pretool::runs_only_with_contained_entry(command, &place.at("home/app"), home)
}

/// A typed program after a `cd` into another project starts in that project,
/// which only the runtime's sink does.
#[test]
fn a_typed_program_in_another_project_takes_the_runtime_sink() {
    let place = Place::new("sibling");
    let other = place.at("home/other");
    std::fs::create_dir_all(other.join(".git")).unwrap();
    std::fs::create_dir_all(other.join("docs")).unwrap();
    let at = other.display();
    for command in [
        format!("cd {at} && {TYPED}"),
        format!("cd {at}; {TYPED}"),
        format!("cd {at}\n{TYPED}"),
        format!("cd {at}/docs && {TYPED}"),
    ] {
        assert!(only_the_runtime_launches(&place, &command), "{command}");
    }
    // Guard's own sink prepares the same program in the session's project.
    let own = place.at("home/app");
    let own = format!("cd {} && {TYPED}", own.display());
    assert!(!only_the_runtime_launches(&place, &own), "{own}");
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
        // Guard's own folder for the temporary files of each session.
        "hol-guard-sessions-1",
        "hol-guard-sessions-1/session-a",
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

const TYPED: &str = "python3 - <<'EOF'\nprint(1)\nEOF";

/// The hook judges the command from the folder the launch starts it in.
#[test]
fn the_check_and_the_launch_name_the_same_folder() {
    let place = Place::new("same");
    let (session, home) = (place.at("home/app"), place.at("home"));
    let folder = place.at("repro");
    let at = folder.display();
    for command in [
        format!("cd {at}; python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {at} && python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {at}\npython3 - <<'EOF' | tail -3\nprint(1)\nEOF"),
        format!("cd {at} && python3 - <<'EOF' 2>&1 | head -5; echo done\nprint(1)\nEOF"),
        format!("cd {at}\npython3 - <<EOF\nprint(1)\nEOF\nls && tail -2 notes.md 2>/dev/null"),
        format!("cd {at}\npython3 -<<'EOF'\nprint(1)\nEOF"),
        format!("cd {at}; python3 <<'EOF'\nprint(1)\nEOF"),
        format!("cd {at}\npython3 -u - <<'EOF'\nprint(1)\nEOF"),
        // The spelling through the link macOS keeps for `/tmp`.
        format!(
            "cd {}/repro && python3 - <<'EOF'\nprint(1)\nEOF",
            place.written()
        ),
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
        // Guard's own sink would start it in the session's project.
        assert!(only_the_runtime_launches(&place, &command), "{command}");
    }
    let open = place.at("open");
    for command in [
        format!("cd {} && {TYPED}", open.display()),
        // The shell runs a command inside a program it was not told to keep.
        format!("cd {at} && python3 - <<EOF\nprint('$(node steps.mjs)')\nEOF"),
        format!("cd {at} && python3 - <<EOF\nprint('`node steps.mjs`')\nEOF"),
        // An open quote makes the shell read the next line as part of the word.
        format!("cd {at} && python3 - <<'EOF\nx'; node steps.mjs\nEOF"),
        format!("cd {at} && python3 - <<\"EOF'\nprint(1)\nEOF"),
        // A joined line hides where the program ends.
        format!("cd {at} && python3 - <<EOF\nprint(1) \\\nEOF\nnode steps.mjs\nEOF"),
        // The shell picks the files these readers are given.
        format!("cd {at} && python3 - <<'EOF'\nprint(1)\nEOF\ncat *.txt"),
        format!("cd {at} && python3 - <<'EOF'\nprint(1)\nEOF\ncat row?.txt"),
        format!("cd {at} && python3 - <<'EOF'\nprint(1)\nEOF\ncat [r]ows.txt"),
        format!("cd {at} && python3 - <<'EOF'\nprint(1)\nEOF\nls ~"),
        // A program that is not in view, and a save made by the shell.
        format!("cd {at} && node --test"),
        format!("cd {at} && make check"),
        format!("cd {at} && python3 steps.py"),
        format!("cd {at} && ls > names.txt"),
        format!("cd {at} && {TYPED}\nnode --test"),
        format!("cd {at} && {TYPED}\necho new > steps.sh"),
        format!("cd {at} && {TYPED}\necho $(node steps.mjs)"),
        format!("cd {at} && {TYPED}\ncd - && ls"),
        format!("cd {at} && {TYPED}\npython3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {at} && python3 - <<'EOF' > steps.sh\nprint(1)\nEOF"),
        format!("cd {at} && python3 - <<'EOF' | sh\nprint(1)\nEOF"),
        format!("cd {at} && python3 - <<'EOF' & node steps.mjs\nprint(1)\nEOF"),
        format!("cd {at} && python3 - <<'EOF'\nprint(1)\n EOF"),
        format!("cd {at}\nnode {at}/steps.mjs"),
        format!("cd {at}; node steps.mjs"),
        format!("cd {at} || node {at}/steps.mjs"),
        format!("cd {at} || python3 - <<'EOF'\nprint(1)\nEOF"),
        format!("cd {at}\npython3 steps.py <<'EOF'\n1\nEOF"),
        format!("cd {at}\nnode - <<'EOF'\n1\nEOF"),
        format!("cd {at}\npython3 -mtool <<'EOF'\n1\nEOF"),
        format!("cd {at}\npython3 -u steps.py <<'EOF'\n1\nEOF"),
        // A word after the end word is the script Python runs, not a reader.
        format!("cd {at} && python3 <<'EOF' cat\nprint(1)\nEOF"),
        format!("cd {at} && python3 <<'EOF' 2>&1 cat\nprint(1)\nEOF"),
        format!("cd {at} && python3 <<'EOF' cat 2>/dev/null | head -5\nprint(1)\nEOF"),
        format!("cd {at} && python3 - <<'EOF' ls; echo done\nprint(1)\nEOF"),
        // The box does not hold a link that lies beside its root.
        format!("cd {} && {TYPED}", place.at("to-repro").display()),
    ] {
        assert_eq!(
            launch_root(&command, &session, &home),
            Some(session.clone()),
            "{command}"
        );
    }
}
