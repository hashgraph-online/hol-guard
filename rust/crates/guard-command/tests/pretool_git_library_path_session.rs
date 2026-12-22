//! A Git read judged from home while the shell exports a home library folder.
//!
//! `cd src && ls; cd .. && git log` is also judged for a failed `cd src`,
//! which leaves the read in the folder above the project. When the project
//! sits directly in home, that folder is home, and every folder below it
//! counted as the read's own. A developer's `~/.local/lib` on the library
//! search path then stopped the read. The entry is now measured against the
//! folder the hook reported, and only when home itself is judged.

use crate::git_helper_fixture::{canonical_spelling, FixtureCleanup};
use guard_command::contained_entry::{Gate, HARNESSES as ENTRY_HARNESSES};
use guard_command::native_command_controls::CompiledNativeCommandControls;
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use guard_contracts::{GuardExecutionEnvironmentV1, PreToolResultV1};
use serde_json::{json, Value};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

const HARNESSES: [&str; 3] = ["claude-code", "codex", "omp"];
const CLIMBS: [&str; 3] = [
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
struct Fixture {
    root: PathBuf,
    entry_on: bool,
    _cleanup: FixtureCleanup,
}

impl Fixture {
    fn new(label: &str) -> Self {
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

    fn at(&self, name: &str) -> PathBuf {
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

    fn judge(
        &self,
        harness: &str,
        payload: &Value,
        session: &Path,
        library: Option<&Path>,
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
        if let Some(library) = library {
            for name in ["DYLD_LIBRARY_PATH", "LD_LIBRARY_PATH"] {
                environment.environment_names.push(name.into());
                environment
                    .library_search_paths
                    .insert(name.into(), library.to_str().unwrap().into());
            }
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

fn calls<'a>(commands: &'a [&'a str]) -> impl Iterator<Item = (&'static str, &'a str)> {
    HARNESSES
        .into_iter()
        .flat_map(move |harness| commands.iter().map(move |command| (harness, *command)))
}

fn assert_stopped(result: &PreToolResultV1, call: &str) {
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

const READ: &str = "git log --oneline -3";

/// An Oh My Pi `bash` call for `command`, with a copy of its input in each of
/// `containers`, and the given folder in it when there is one.
fn bash_call(command: &str, session: &Path, containers: &[(&str, Option<Value>)]) -> Value {
    let mut payload = json!({"tool_name": "bash", "cwd": session.to_str(),
        "tool_input": {"command": command}});
    for (container, folder) in containers {
        payload[*container]["command"] = json!(command);
        if let Some(folder) = folder {
            payload[*container]["cwd"] = folder.clone();
        }
    }
    payload
}

#[test]
fn a_call_that_names_home_as_its_folder_keeps_the_stop_in_every_container() {
    for entry_on in [false, true] {
        let mut fixture = Fixture::new(&format!("container-{entry_on}"));
        fixture.entry_on = entry_on;
        let library = fixture.at("home/.local/lib");
        let project = fixture.at("home/project");
        let home = || Some(json!(fixture.at("home")));
        for containers in [
            &[("tool_input", home())][..],
            &[("toolInput", home())],
            &[("arguments", home())],
            &[("toolInput", home()), ("arguments", home())],
            &[("tool_input", home()), ("toolInput", home())],
            &[("tool_input", Some(json!(project))), ("arguments", home())],
            &[("arguments", Some(json!(7)))],
        ] {
            let call = bash_call(READ, &project, containers);
            let result = fixture.judge("omp", &call, &project, Some(&library));
            assert_stopped(&result, &format!("{containers:?}"));
        }
        // The climb is stopped for every harness that carries such a folder.
        for (harness, command) in calls(&CLIMBS) {
            for container in ["tool_input", "toolInput", "arguments", "params"] {
                for value in [json!(project), json!(""), Value::Null] {
                    let mut call = bash_call(command, &project, &[(container, Some(value))]);
                    if harness != "omp" {
                        call["tool_name"] = json!("Bash");
                    }
                    let result = fixture.judge(harness, &call, &project, Some(&library));
                    assert_stopped(&result, &format!("{harness}: {command}: {container}"));
                }
            }
        }
    }
}

#[test]
fn a_copied_input_without_a_folder_stays_quiet() {
    for entry_on in [false, true] {
        let mut fixture = Fixture::new(&format!("copied-{entry_on}"));
        fixture.entry_on = entry_on;
        let library = fixture.at("home/.local/lib");
        let project = fixture.at("home/project");
        for containers in [
            &[("toolInput", None)][..],
            &[("arguments", None)],
            &[("toolInput", None), ("arguments", None)],
        ] {
            let call = bash_call(CLIMBS[0], &project, containers);
            let result = fixture.judge("omp", &call, &project, Some(&library));
            assert_eq!(result.minimum_action, "allow", "{containers:?}");
        }
    }
}

#[test]
fn a_bridged_call_that_names_home_keeps_the_stop() {
    let fixture = Fixture::new("bridged");
    let library = fixture.at("home/.local/lib");
    let project = fixture.at("home/project");
    let eval = |arguments: String| {
        let code = format!("const r = await tool.bash({{{arguments}}}); display(r);");
        json!({"tool_name": "eval", "cwd": project.to_str(),
            "tool_input": {"language": "js", "code": code}})
    };
    let named = eval(format!(
        "command: {}, cwd: {}",
        json!(READ),
        json!(fixture.at("home"))
    ));
    let result = fixture.judge("omp", &named, &project, Some(&library));
    assert_stopped(&result, "a bridged call that names home");
    let climb = eval(format!("command: {}", json!(CLIMBS[0])));
    let result = fixture.judge("omp", &climb, &project, Some(&library));
    assert_eq!(result.minimum_action, "allow", "{}", result.reason_code);
}
