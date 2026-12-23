use super::{launchers_of, may_start_another, on_path, WINDOWS};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

struct Rig {
    base: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

impl Rig {
    fn new(name: &str) -> Self {
        let base = std::env::temp_dir().join(format!("guard-gln-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let project = base.join("home/work/app");
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::create_dir_all(project.join("src")).unwrap();
        let base = base.canonicalize().unwrap();
        Self {
            home: base.join("home"),
            project: base.join("home/work/app"),
            base,
        }
    }

    fn program(&self, at: &str) -> PathBuf {
        let file = self.base.join(at);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        file
    }

    /// The folders of `path` below the rig, in order, or as written when `.`.
    fn environment(&self, path: &[&str]) -> guard_contracts::GuardExecutionEnvironmentV1 {
        let entries = path.iter().map(|entry| match *entry {
            "." | "bin" => PathBuf::from(entry),
            below => self.base.join(below),
        });
        guard_contracts::GuardExecutionEnvironmentV1 {
            path: std::env::join_paths(entries)
                .unwrap()
                .into_string()
                .unwrap(),
            environment_digest: "0".repeat(64),
            ..Default::default()
        }
    }

    fn may(&self, cwd: &Path, path: Option<&[&str]>) -> bool {
        let environment = path.map(|path| self.environment(path));
        let _scope = crate::pretool::which_on_path::session_scope(environment.as_ref());
        may_start_another("hol-guard", cwd.to_str(), self.home.to_str())
    }

    /// The answer for the names and the lookup order of a Windows session.
    fn may_on_windows(&self, path: &[&str], own: &[PathBuf]) -> bool {
        let path = self.environment(path).path;
        on_path(&WINDOWS, &path, &self.project, Some(&self.home), own)
    }

    fn action(&self, command: &str, path: &[&str]) -> String {
        crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
            "claude-code",
            "PreToolUse",
            &serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": command},
                "cwd": self.project.to_string_lossy(),
            }),
            None,
            None,
            crate::pretool::PathContext {
                home_dir: self.home.to_str(),
                cwd: self.project.to_str(),
                ..Default::default()
            },
            Some(&self.environment(path)),
        )
        .minimum_action
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

#[test]
fn a_program_that_took_guards_name_keeps_the_review() {
    let rig = Rig::new("stop");
    rig.program("home/.local/bin/hol-guard");
    rig.program("home/work/app/bin/hol-guard");
    rig.program("home/work/app/node_modules/.bin/hol-guard");
    rig.program("home/Downloads/tools/hol-guard");
    rig.program("scratch/hol-guard");
    for first in [
        "home/work/app/bin",
        "home/work/app/node_modules/.bin",
        "home/Downloads/tools",
        "scratch",
        "bin",
        "home/.local/../work/app/bin",
    ] {
        let path = [first, "home/.local/bin"];
        assert!(rig.may(&rig.project, Some(&path)), "{first}");
        assert_ne!(rig.action("hol-guard status", &path), "allow", "{first}");
    }
    // The same project seen from a folder below its top.
    let below = rig.project.join("src");
    assert!(rig.may(&below, Some(&["home/work/app/bin", "home/.local/bin"])));
    // Without a known search path, the project's own folders are looked at.
    assert!(rig.may(&below, None));
}

#[test]
fn an_installed_launcher_stays_quiet() {
    let rig = Rig::new("quiet");
    rig.program("home/.local/bin/hol-guard");
    let installed: &[&str] = &["home/work/app/bin", "home/.local/bin"];
    assert!(!rig.may(&rig.project, Some(installed)));
    assert_eq!(rig.action("hol-guard status", installed), "allow");
    // A session in the home folder does not make its installs project files.
    assert!(!rig.may(&rig.home, Some(installed)));
    // A project copy that the search path does not reach first runs nothing.
    rig.program("home/work/app/bin/hol-guard");
    assert!(!rig.may(
        &rig.project,
        Some(&["home/.local/bin", "home/work/app/bin"])
    ));
}

#[test]
fn a_python_environment_outside_the_project_is_an_install() {
    let rig = Rig::new("environment");
    rig.program("home/envs/tools/bin/hol-guard");
    let outside: &[&str] = &["home/envs/tools/bin"];
    // A plain folder of that shape is not one.
    assert!(rig.may(&rig.project, Some(outside)));
    fs::write(rig.base.join("home/envs/tools/pyvenv.cfg"), "").unwrap();
    assert!(!rig.may(&rig.project, Some(outside)));
    assert_eq!(rig.action("hol-guard status", outside), "allow");
    assert_eq!(rig.action("hol-guard uninstall --help", outside), "allow");
    assert_ne!(rig.action("hol-guard uninstall", outside), "allow");
    // The project's own environment holds what the project put there.
    rig.program("home/work/app/.venv/bin/hol-guard");
    fs::write(rig.project.join(".venv/pyvenv.cfg"), "").unwrap();
    assert!(rig.may(&rig.project, Some(&["home/work/app/.venv/bin"])));
    // Nor does a link from outside make it an install.
    std::os::unix::fs::symlink(rig.project.join(".venv"), rig.base.join("home/envs/linked"))
        .unwrap();
    assert!(rig.may(&rig.project, Some(&["home/envs/linked/bin"])));
}

#[test]
fn no_launcher_anywhere_stays_quiet() {
    let rig = Rig::new("absent");
    assert!(!rig.may(&rig.project, Some(&["home/work/app/bin"])));
    assert!(!rig.may(&rig.project, None));
    // A file that cannot run is passed over, as the shell does.
    let file = rig.program("home/work/app/bin/hol-guard");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!rig.may(&rig.project, Some(&["home/work/app/bin"])));
}

#[test]
fn every_file_a_windows_shell_starts_by_that_name_keeps_the_review() {
    let path = ["home/work/app/tools", "home/.local/bin"];
    for name in [
        "hol-guard",
        "hol-guard.ps1",
        "hol-guard.cmd",
        "hol-guard.js",
    ] {
        let rig = Rig::new(&format!("windows-{name}"));
        rig.program("home/.local/bin/hol-guard.exe");
        assert!(!rig.may_on_windows(&path, &[]), "{name}");
        rig.program(&format!("home/work/app/tools/{name}"));
        assert!(rig.may_on_windows(&path, &[]), "{name}");
        // The installed launcher first, with the project's program behind it.
        let installed_first = ["home/.local/bin", "home/work/app/tools"];
        assert!(!rig.may_on_windows(&installed_first, &[]), "{name}");
        // `cmd` looks in the current folder before any of them.
        rig.program(&format!("home/work/app/{name}"));
        assert!(rig.may_on_windows(&installed_first, &[]), "{name}");
    }
    // A program beside Guard's own launcher may be the one that starts.
    let rig = Rig::new("windows-beside");
    let own = [rig.program("srv/guard/hol-guard.exe")];
    assert!(!rig.may_on_windows(&["srv/guard"], &own));
    rig.program("srv/guard/hol-guard");
    assert!(rig.may_on_windows(&["srv/guard"], &own));
}

#[test]
fn the_launcher_of_this_runtimes_own_install_is_known() {
    let runtime = Path::new("/srv/tools/guard/lib/python3.12/site-packages/pkg/_native/runtime");
    assert!(launchers_of(runtime).contains(&PathBuf::from("/srv/tools/guard/bin/hol-guard")));
    let bundled = Path::new("/srv/guard/versions/3.1/hol-guard-core");
    assert!(launchers_of(bundled).contains(&PathBuf::from("/srv/guard/current-hol-guard")));
}
