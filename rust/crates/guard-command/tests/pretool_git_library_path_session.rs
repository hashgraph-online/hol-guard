//! A Git read judged from home while the shell exports a home library folder.
//!
//! `cd src && ls; cd .. && git log` is also judged for a failed `cd src`,
//! which leaves the read in the folder above the project. When the project
//! sits directly in home, that folder is home, and every folder below it
//! counted as the read's own. A developer's `~/.local/lib` on the library
//! search path then stopped the read. For that one climb, and only when every
//! condition of `git_session_directory` is proven, the entry is measured
//! against the session's repository instead.

use crate::git_helper_fixture::{canonical_spelling, FixtureCleanup};
use guard_command::contained_entry::{Gate, HARNESSES as ENTRY_HARNESSES};
use guard_command::native_command_controls::CompiledNativeCommandControls;
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::{json, Value};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

const HARNESSES: [&str; 3] = ["claude-code", "codex", "omp"];
/// The first two are the climb that runs; the third leaves the project.
pub(crate) const CLIMBS: [&str; 3] = [
    "cd src && ls; cd .. && git log --oneline -3",
    "cd src; ls; cd ..; git status --short",
    "cd .. && git log --oneline -3",
];

fn git(home: &Path, directory: &Path, arguments: &[&str]) {
    let mut command = std::process::Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("GIT_") {
            command.env_remove(name);
        }
    }
    let status = command
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["-c", "user.name=Guard Fixture"])
        .args(["-c", "user.email=guard-fixture@example.invalid"])
        .arg("-C")
        .arg(directory)
        .args(arguments)
        .status()
        .unwrap();
    assert!(status.success(), "git {arguments:?}");
}

/// `home/project` with a committed `src/index.ts`, and `home/.local/lib`.
pub(crate) struct Fixture {
    root: PathBuf,
    pub(crate) entry_on: bool,
    _cleanup: FixtureCleanup,
}

impl Fixture {
    pub(crate) fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "guard-git-library-session-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home")).unwrap();
        let root = canonical_spelling(&root);
        let fixture = Self {
            _cleanup: FixtureCleanup(root.clone()),
            root,
            entry_on: false,
        };
        fixture.checkout("home/project");
        fixture.folder("");
        for folder in ["home", "home/.local", "home/.local/lib", "home/project/lib"] {
            fixture.folder(folder);
        }
        fixture
    }

    pub(crate) fn at(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// A folder no other user can write, whatever the test's umask is.
    fn folder(&self, name: &str) {
        let folder = self.at(name);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn checkout(&self, name: &str) {
        self.folder(name);
        let project = self.at(name);
        let home = self.at("home");
        git(&home, &project, &["init", "--quiet", "-b", "main"]);
        std::fs::create_dir_all(project.join("src")).unwrap();
        std::fs::write(project.join("src/index.ts"), "export const a = 1;\n").unwrap();
        git(&home, &project, &["add", "-A"]);
        git(&home, &project, &["commit", "--quiet", "-m", "fixture"]);
    }

    fn decide(
        &self,
        harness: &str,
        command: &str,
        session: &Path,
        library: Option<&Path>,
        reported: bool,
    ) -> PreToolResultV1 {
        let mut payload = json!({"tool_name": "Bash", "tool_input": {"command": command}});
        if reported {
            payload["cwd"] = json!(session.to_str());
        }
        self.judge(harness, &payload, session, library)
    }

    pub(crate) fn judge(
        &self,
        harness: &str,
        payload: &Value,
        session: &Path,
        library: Option<&Path>,
    ) -> PreToolResultV1 {
        let exported: Vec<_> = ["DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH"]
            .into_iter()
            .filter_map(|name| library.map(|library| (name, library)))
            .collect();
        self.judge_exported(harness, payload, session, &exported)
    }

    /// As [`Self::judge`], with a folder of its own for each variable.
    fn judge_exported(
        &self,
        harness: &str,
        payload: &Value,
        session: &Path,
        exported: &[(&str, &Path)],
    ) -> PreToolResultV1 {
        let home = self.at("home");
        let guard_home = self.at("guard-home");
        std::fs::create_dir_all(&guard_home).unwrap();
        let all = ENTRY_HARNESSES.iter().map(|name| (*name).to_owned());
        let gate = if self.entry_on {
            Gate::with_declined(all.collect(), Default::default())
        } else {
            Gate::with_declined(Default::default(), all.collect())
        };
        guard_command::contained_entry::write(&guard_home, &gate.unwrap()).unwrap();
        let mut environment = GuardExecutionEnvironmentV1 {
            path: std::env::var("PATH").unwrap(),
            environment_names: vec!["GIT_CONFIG_NOSYSTEM".into()],
            environment_digest: "0".repeat(64),
            home: home.to_str().map(str::to_owned),
            git_config_no_system: true,
            ..Default::default()
        };
        for (name, library) in exported {
            environment.environment_names.push((*name).into());
            environment
                .library_search_paths
                .insert((*name).into(), library.to_str().unwrap().into());
        }
        environment.environment_names.sort();
        evaluate_pre_tool_envelope_with_execution_context(
            harness,
            "PreToolUse",
            payload,
            Some(&git_allow()),
            None,
            PathContext {
                home_dir: home.to_str(),
                guard_home: guard_home.to_str(),
                cwd: session.to_str(),
                ..Default::default()
            },
            Some(&environment),
        )
    }

    fn allows(&self, commands: &[&str], session: &Path, library: Option<&Path>) {
        for (harness, command) in calls(commands) {
            let result = self.decide(harness, command, session, library, true);
            assert_eq!(
                result.minimum_action, "allow",
                "{harness}: {command}: {} {}",
                result.reason_code, result.reason
            );
        }
    }

    /// Guard's own decision stops the call; being sent to the sandbox is not
    /// a stop.
    fn stops(&self, commands: &[&str], session: &Path, library: Option<&Path>) {
        for (harness, command) in calls(commands) {
            let result = self.decide(harness, command, session, library, true);
            assert_stopped(&result, &format!("{harness}: {command}"));
        }
    }
}

pub(crate) fn calls<'a>(commands: &'a [&'a str]) -> impl Iterator<Item = (&'static str, &'a str)> {
    HARNESSES
        .into_iter()
        .flat_map(move |harness| commands.iter().map(move |command| (harness, *command)))
}

pub(crate) fn assert_stopped(result: &PreToolResultV1, call: &str) {
    assert!(
        !matches!(
            result.minimum_action.as_str(),
            "allow" | "warn" | "sandbox-required"
        ),
        "{call}: {} {}",
        result.minimum_action,
        result.reason_code
    );
}

/// Every permission the Git extension declares, enabled.
fn git_allow() -> CompiledNativeCommandControls {
    let program = guard_command::native_command_program::packaged_command_program().unwrap();
    let controls: Vec<_> = program
        .extensions
        .iter()
        .filter(|extension| extension.extension_id == "command.git")
        .flat_map(|extension| extension.permissions.iter())
        .map(|permission| {
            json!({"target_kind":"permission", "target_id":permission.permission_id, "state":"enabled"})
        })
        .collect();
    let mut binding: guard_contracts::NativeCommandControlBindingV1 =
        serde_json::from_value(json!({
            "schema":"guard.native-command-control-binding.v1",
            "program_digest":program.program_digest, "catalog_digest":program.catalog_digest,
            "trust_digest":program.trust_digest, "health":"protected", "revision":1,
            "managed_revision":0, "effective_digest":"", "layers":[{
                "schema_version":"1.0.0", "kind":"local-admin",
                "catalog_digest":program.catalog_digest,
                "global_lockdown":false, "controls":controls
            }]
        }))
        .unwrap();
    binding.effective_digest = binding.compute_effective_digest().unwrap();
    CompiledNativeCommandControls::new(&binding).unwrap()
}

#[test]
fn a_git_read_climbing_from_a_project_runs_with_a_home_library_path() {
    for entry_on in [false, true] {
        let mut fixture = Fixture::new(&format!("quiet-{entry_on}"));
        fixture.entry_on = entry_on;
        let library = fixture.at("home/.local/lib");
        let project = fixture.at("home/project");
        fixture.allows(&CLIMBS[..2], &project, None);
        fixture.allows(&CLIMBS[..2], &project, Some(&library));
    }
}

#[test]
fn a_session_in_home_keeps_the_stop() {
    let fixture = Fixture::new("in-home");
    let library = fixture.at("home/.local/lib");
    let link = fixture.at("home-link");
    symlink(fixture.at("home"), &link).unwrap();
    // The same reads run without the library path, so the path is the cause.
    let commands = [
        "cd project && ls; cd .. && git status --short",
        "cd project && ls; cd .. && git log --oneline -3",
    ];
    for session in [fixture.at("home"), link] {
        fixture.stops(&commands, &session, Some(&library));
        // A plain read there may run in the sandbox, as before, never on the host.
        for (harness, command) in calls(&["git log --oneline -3"]) {
            let result = fixture.decide(harness, command, &session, Some(&library), true);
            assert!(
                !matches!(result.minimum_action.as_str(), "allow" | "warn"),
                "{harness}: {command}: {}",
                result.reason_code
            );
        }
    }
}

#[test]
fn an_unreported_session_folder_keeps_the_stop() {
    let fixture = Fixture::new("unreported");
    let library = fixture.at("home/.local/lib");
    let project = fixture.at("home/project");
    for (harness, command) in calls(&CLIMBS) {
        let result = fixture.decide(harness, command, &project, Some(&library), false);
        assert_stopped(&result, &format!("{harness}: {command}"));
    }
}

#[test]
fn a_library_path_inside_the_checkout_keeps_the_stop() {
    let fixture = Fixture::new("in-checkout");
    let project = fixture.at("home/project");
    let library = fixture.at("home/project/lib");
    fixture.stops(&CLIMBS, &project, Some(&library));
    let link = fixture.at("home/project-link");
    symlink(&project, &link).unwrap();
    fixture.stops(&CLIMBS, &link, Some(&library));
    // From a subfolder the climb has to reach home to meet the new rule.
    let commands = ["cd ../.. && git log --oneline -3"];
    fixture.stops(&commands, &project.join("src"), Some(&library));
}

#[test]
fn a_folder_between_home_and_the_project_keeps_the_stop() {
    let fixture = Fixture::new("between");
    fixture.checkout("home/work/app");
    fixture.folder("home/work");
    fixture.folder("home/work/lib");
    fixture.stops(
        &CLIMBS,
        &fixture.at("home/work/app"),
        Some(&fixture.at("home/work/lib")),
    );
}

#[test]
fn a_configured_helper_in_the_parent_folder_keeps_the_stop() {
    let fixture = Fixture::new("helper");
    let home = fixture.at("home");
    git(&home, &home, &["init", "--quiet", "-b", "main"]);
    git(
        &home,
        &home,
        &["config", "core.fsmonitor", "./synthetic-never-execute"],
    );
    let library = fixture.at("home/.local/lib");
    let commands = [CLIMBS[1], "cd src && ls; cd .. && git status --short"];
    fixture.stops(&commands, &fixture.at("home/project"), Some(&library));
}

#[test]
fn a_library_path_the_command_sets_keeps_the_stop() {
    let fixture = Fixture::new("command-set");
    let library = fixture.at("home/.local/lib");
    let project = fixture.at("home/project");
    let entry = library.to_str().unwrap();
    for name in ["DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH"] {
        let commands = [
            format!("export {name}={entry}; cd .. && git log --oneline -3"),
            format!("cd .. && {name}={entry} git log --oneline -3"),
            format!("{name}={entry} git log --oneline -3"),
        ];
        let commands: Vec<&str> = commands.iter().map(String::as_str).collect();
        for exported in [None, Some(library.as_path())] {
            fixture.stops(&commands, &project, exported);
        }
    }
}

#[test]
fn a_write_into_the_library_folder_before_the_read_keeps_the_stop() {
    for entry_on in [false, true] {
        let mut fixture = Fixture::new(&format!("write-{entry_on}"));
        fixture.entry_on = entry_on;
        let library = fixture.at("home/.local/lib");
        let entry = library.to_str().unwrap().to_owned();
        let commands = [
            "cp src/index.ts ~/.local/lib/ && cd .. && git log --oneline -3".to_owned(),
            format!("cp src/index.ts {entry}/ && cd .. && git log --oneline -3"),
            "cd .. && cp project/src/index.ts .local/lib/ && git log --oneline -3".to_owned(),
            "cd src && ls; cd .. && cp src/index.ts ../.local/lib/ && git log -1".to_owned(),
        ];
        let commands: Vec<&str> = commands.iter().map(String::as_str).collect();
        fixture.stops(&commands, &fixture.at("home/project"), Some(&library));
    }
}

#[test]
fn any_other_way_back_to_home_keeps_the_stop() {
    let fixture = Fixture::new("other-form");
    let library = fixture.at("home/.local/lib");
    let commands = [
        CLIMBS[2],
        "cd ~ && git log --oneline -3",
        "cd src && ls; cd ../.. && git log --oneline -3",
        "cd ./src && ls; cd ../.. && git log --oneline -3",
    ];
    fixture.stops(&commands, &fixture.at("home/project"), Some(&library));
}

#[test]
fn home_as_a_checkout_keeps_the_stop_wherever_the_session_is() {
    let fixture = Fixture::new("home-checkout");
    let home = fixture.at("home");
    let library = fixture.at("home/.local/lib");
    fixture.checkout("outside");
    git(&home, &home, &["init", "--quiet", "-b", "main"]);
    fixture.stops(&CLIMBS, &fixture.at("home/project"), Some(&library));
    let commands = [
        "cd ~ && git log --oneline -3",
        "cd ../home && git status --short",
    ];
    fixture.stops(&commands, &fixture.at("outside"), Some(&library));
}

#[test]
fn a_library_path_in_another_worktree_keeps_the_stop() {
    let fixture = Fixture::new("worktree");
    let home = fixture.at("home");
    let project = fixture.at("home/project");
    let linked = fixture.at("home/linked");
    let add = [
        "worktree",
        "add",
        "--quiet",
        linked.to_str().unwrap(),
        "-b",
        "side",
    ];
    git(&home, &project, &add);
    for folder in ["home/linked", "home/linked/lib"] {
        fixture.folder(folder);
    }
    let climbs = &CLIMBS[..2];
    // The same reads run with a library folder outside both worktrees.
    let library = fixture.at("home/.local/lib");
    for session in [&project, &linked] {
        fixture.allows(climbs, session, Some(&library));
        fixture.stops(climbs, session, Some(&fixture.at("home/linked/lib")));
        fixture.stops(climbs, session, Some(&fixture.at("home/project/lib")));
    }
    // A worktree that was moved away leaves the set unknown.
    std::fs::rename(&linked, fixture.at("home/moved")).unwrap();
    fixture.stops(climbs, &project, Some(&library));
}

/// One variable naming a good folder says nothing about the other. The macOS
/// loader never reads `LD_LIBRARY_PATH`, so only there is its value ignored.
#[test]
fn each_library_variable_is_judged_on_its_own_folder() {
    const LINUX: &str = "LD_LIBRARY_PATH";
    const MACOS: &str = "DYLD_LIBRARY_PATH";
    for entry_on in [false, true] {
        let mut fixture = Fixture::new(&format!("each-variable-{entry_on}"));
        fixture.entry_on = entry_on;
        let project = fixture.at("home/project");
        let own = fixture.at("home/project/lib");
        let tools = fixture.at("home/.local/lib");
        let (own, tools) = (own.as_path(), tools.as_path());
        let ignored = cfg!(target_os = "macos");
        let cases: [(&[(&str, &Path)], bool); 5] = [
            (&[(LINUX, own), (MACOS, tools)], ignored),
            (&[(LINUX, own)], ignored),
            (&[(LINUX, tools), (MACOS, own)], false),
            (&[(LINUX, tools), (MACOS, tools)], true),
            (&[(LINUX, tools)], true),
        ];
        for (exported, quiet) in cases {
            for (harness, command) in calls(&CLIMBS[..1]) {
                let payload = json!({
                    "tool_name": "Bash",
                    "tool_input": {"command": command},
                    "cwd": project.to_str(),
                });
                let result = fixture.judge_exported(harness, &payload, &project, exported);
                let call = format!("{harness}: entry {entry_on}: {exported:?}");
                if quiet {
                    assert_eq!(
                        result.minimum_action, "allow",
                        "{call}: {}",
                        result.reason_code
                    );
                } else {
                    assert_stopped(&result, &call);
                }
            }
        }
    }
}
