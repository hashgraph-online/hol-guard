//! A script written and run after a `cd` is looked for in every folder the
//! shell can be in by then.
use std::path::Path;

use super::super::{runs_only_scripts_it_wrote, without_written_launches};
use crate::pretool::PathContext;

const WRITE: &str = "cat > g.py <<'PY'\nprint(1)\nPY\n";

struct Folders {
    _root: tempfile::TempDir,
    cwd: String,
    other: String,
    home: String,
}

impl Folders {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        let folder = |name: &str| {
            let folder = base.join(name);
            std::fs::create_dir_all(folder.join("sub")).unwrap();
            folder.to_str().unwrap().to_owned()
        };
        Self {
            cwd: folder("project"),
            other: folder("other"),
            home: folder("home"),
            _root: root,
        }
    }

    fn context(&self) -> PathContext<'_> {
        PathContext {
            cwd: Some(&self.cwd),
            home_dir: Some(&self.home),
            shell_home_matches: true,
            cdpath_unset: true,
            ..PathContext::default()
        }
    }

    fn spelled(&self, text: &str) -> bool {
        runs_only_scripts_it_wrote(text, self.context())
    }
}

#[test]
fn a_script_written_and_run_after_a_plain_cd_is_the_one_the_text_spells() {
    let folders = Folders::new();
    let other = &folders.other;
    for text in [
        format!("cd {other}; {WRITE}python3 g.py"),
        format!("cd {other}\n{WRITE}python3 g.py"),
        format!("cd {other} && {WRITE}python3 g.py a b"),
        format!("cd \"{other}\" && {WRITE}python3 ./g.py").replace("cat > g.py", "cat > ./g.py"),
        format!("mkdir -p {other}/new && cd {other}/new && {WRITE}python3 g.py"),
        format!("cd ~/sub; {WRITE}python3 g.py"),
        format!("cd \"$HOME/sub\"; {WRITE}python3 g.py"),
        format!("cd sub\n{WRITE}python3 g.py"),
        format!("cd {other}; sed -n 1,3p notes.md; {WRITE}python3 g.py"),
        format!("cd {other}; cd sub; {WRITE}python3 g.py"),
        // The write and the launch spell one file in two ways.
        format!("cd {other}; {WRITE}python3 g.py").replace("> g.py", &format!("> {other}/g.py")),
        format!("cd {other}; {WRITE}python3 {other}/g.py"),
        format!("{WRITE}cd {other}; python3 g.py").replace("> g.py", &format!("> {other}/g.py")),
        format!("{WRITE}cd {other} && python3 g.py").replace("> g.py", &format!("> {other}/g.py")),
    ] {
        assert!(folders.spelled(&text), "{text:?}");
    }
}

#[test]
fn a_file_in_any_folder_the_shell_can_be_in_is_looked_at() {
    // The shell stays in the project when the `cd` fails, so an older script
    // of that name in either folder may be the one that runs.
    for name in ["project", "other"] {
        let folders = Folders::new();
        let folder = if name == "project" {
            &folders.cwd
        } else {
            &folders.other
        };
        let text = format!("cd {}; {WRITE}python3 g.py", folders.other);
        std::fs::write(Path::new(folder).join("g.py"), "print(22)\n").unwrap();
        assert!(!folders.spelled(&text), "{name}");
        let left = without_written_launches(&text, &text, &text, folders.context()).unwrap();
        assert_eq!(left.earlier, ["print(22)\n"], "{name}");
        // The text an approved run left behind is the one spelled here.
        std::fs::write(Path::new(folder).join("g.py"), "print(1)\n").unwrap();
        assert!(folders.spelled(&text), "{name}");
    }
}

#[test]
fn a_success_in_another_folder_does_not_vouch_for_the_file_that_runs() {
    // The write lands in the project when the first `cd` fails, and the launch
    // still runs the older script the full path names.
    let folders = Folders::new();
    let other = &folders.other;
    std::fs::write(Path::new(other).join("g.py"), "print(22)\n").unwrap();
    for text in [
        format!("cd {other}\ncat > g.py <<'PY' && python3 {other}/g.py\nprint(1)\nPY"),
        format!("cat > {other}/g.py <<'PY' && cd {other} && python3 g.py\nprint(1)\nPY"),
    ] {
        assert!(!folders.spelled(&text), "{text:?}");
        let left = without_written_launches(&text, &text, &text, folders.context()).unwrap();
        assert_eq!(left.earlier, ["print(22)\n"], "{text:?}");
    }
}

#[test]
fn a_folder_or_a_file_the_text_does_not_settle_keeps_the_failure() {
    let folders = Folders::new();
    let other = &folders.other;
    for text in [
        // The shell moves between the write and the launch.
        format!("{WRITE}cd {other}; python3 g.py"),
        format!("cd {other}; {WRITE}cd {}; python3 g.py", folders.cwd),
        format!("{WRITE}cd {other}; cd sub; python3 g.py")
            .replace("> g.py", &format!("> {other}/g.py")),
        // Another program puts a file there.
        format!("cd {other}; cp old.py g.py; {WRITE}python3 g.py"),
        format!("cd {other}; {WRITE}cp old.py g.py; python3 g.py"),
        format!("cd {other}; {WRITE}sed -i s/a/b/ g.py; python3 g.py"),
        format!("cd {other}; {WRITE}sed -n 'w g.py' old.py; python3 g.py"),
        format!("cd {other}; {WRITE}sed -n 1p g.py -i; python3 g.py"),
        format!("cd {other}; {WRITE}sed -n 1p -f old.sed; python3 g.py"),
        // The write may be skipped or fail.
        format!("cd {other}; false || {WRITE}python3 g.py"),
        // Folders only the shell can name.
        format!("cd $W; {WRITE}python3 g.py"),
        format!("cd -; {WRITE}python3 g.py"),
        format!("cd ~other; {WRITE}python3 g.py"),
        format!("cd ../x; {WRITE}python3 g.py"),
        format!("cd {other}/../x; {WRITE}python3 g.py"),
        format!("cd \"$(cp old.py g.py)\"; {WRITE}python3 g.py"),
        format!("pushd {other}; {WRITE}python3 g.py"),
        format!("builtin cd {other}; {WRITE}python3 g.py"),
        format!("HOME={other} cd; {WRITE}python3 g.py"),
        format!("HOME={other}; cd ~/sub; {WRITE}python3 g.py"),
        format!("CDPATH={other}; cd sub; {WRITE}python3 g.py"),
        // Each round moves one folder deeper.
        format!("for i in 1 2; do cd sub; {WRITE}python3 g.py; done"),
        // `/proc` names another folder for each process.
        format!("cd /proc/self/cwd; {WRITE}python3 g.py"),
        // A shell looks for a missing script on its search path.
        format!("cd {other}; {WRITE}bash g.sh").replace("g.py", "g.sh"),
    ] {
        assert!(!folders.spelled(&text), "{text:?}");
    }
}

#[test]
fn a_name_the_environment_could_send_elsewhere_needs_a_known_environment() {
    let folders = Folders::new();
    let read = |text: &str, context| runs_only_scripts_it_wrote(text, context);
    let relative = format!("cd sub; {WRITE}python3 g.py");
    let home = format!("cd ~/sub; {WRITE}python3 g.py");
    let searched = PathContext {
        cdpath_unset: false,
        ..folders.context()
    };
    assert!(!read(&relative, searched));
    assert!(read(&home, searched));
    let elsewhere = PathContext {
        shell_home_matches: false,
        ..folders.context()
    };
    assert!(read(&relative, elsewhere));
    assert!(!read(&home, elsewhere));
}
