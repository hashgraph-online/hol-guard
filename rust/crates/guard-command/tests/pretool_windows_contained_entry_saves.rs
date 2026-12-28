#![cfg(windows)]

//! A save after changing directory on Windows must retain review or a stronger
//! outcome until the launch binds the entered directory identity. A projected
//! read alone cannot authorize an uncontained write.

use crate::windows_chains::*;
use guard_command::contained_entry;
use guard_command::pretool::windows_container::answering;
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::PathBuf;

const HARNESS: &str = "claude-code";

struct Bench {
    _fixture: tempfile::TempDir,
    guard_home: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Bench {
    fn new() -> Self {
        let (_fixture, home, work, other) = project();
        for folder in [&work, &other] {
            std::fs::create_dir_all(folder.join("docs")).unwrap();
            std::fs::write(folder.join("docs/plan.md"), "TODO one\nTODO two\n").unwrap();
        }
        Self {
            _fixture,
            guard_home: tempfile::tempdir().unwrap(),
            home,
            work,
        }
    }

    /// What the call is decided as with the sandbox's switch off, then on.
    fn both(&self, command: &str) -> [(String, String); 2] {
        [false, true].map(|on| {
            let names = on.then(|| HARNESS.to_owned()).into_iter().collect();
            let gate = contained_entry::Gate::new(names).unwrap();
            contained_entry::write(self.guard_home.path(), &gate).unwrap();
            // The names a session reports hold no CDPATH, so a bare folder
            // name is the one in the project.
            let environment = guard_contracts::GuardExecutionEnvironmentV1 {
                path: std::env::var("PATH").unwrap_or_default(),
                environment_digest: "0".repeat(64),
                home: Some(self.home.to_str().unwrap().to_owned()),
                ..Default::default()
            };
            let result = evaluate_pre_tool_envelope_with_execution_context(
                HARNESS,
                "PreToolUse",
                &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
                Some(&default_controls()),
                None,
                PathContext {
                    home_dir: self.home.to_str(),
                    guard_home: self.guard_home.path().to_str(),
                    cwd: self.work.to_str(),
                    ..PathContext::default()
                },
                Some(&environment),
            );
            (result.minimum_action, result.reason_code)
        })
    }

    fn spelled(&self, path: &str) -> String {
        self.home.join(path).to_str().unwrap().replace('\\', "/")
    }
}

#[test]
fn a_read_saved_after_a_cd_into_the_project_stays_held() {
    let _host = answering(true);
    let bench = Bench::new();
    let work = bench.spelled("work");
    let drive = format!("/{}{}", work[..1].to_lowercase(), &work[2..]);
    for command in [
        "cd docs && grep -n TODO plan.md > todo.txt".to_owned(),
        "cd docs && grep -n TODO plan.md > todo.txt && wc -l todo.txt".to_owned(),
        "cd docs && sort plan.md | uniq > sorted.txt; head -3 sorted.txt".to_owned(),
        "cd ./docs && echo one >> log.txt".to_owned(),
        "cd docs && head -5 plan.md > first.txt 2>&1".to_owned(),
        format!("cd \"{work}\" && grep -n TODO docs/plan.md > todo.txt"),
        format!("cd \"{work}/docs\" && ls > files.txt"),
        format!("cd \"{drive}\" && ls docs > files.txt"),
    ] {
        for (action, reason) in bench.both(&command) {
            assert!(
                matches!(
                    action.as_str(),
                    "review" | "require-reapproval" | "sandbox-required" | "block"
                ),
                "{command}: {action} {reason}"
            );
        }
    }
}

#[test]
fn a_save_that_leaves_the_project_or_is_held_by_name_is_still_reviewed() {
    let _host = answering(true);
    let bench = Bench::new();
    let other = bench.spelled("other-project");
    for command in [
        "cd docs && grep -n TODO plan.md > ../../todo.txt".to_owned(),
        "cd .. && echo one > note.txt".to_owned(),
        format!("cd \"{other}\" && grep -n TODO docs/plan.md > todo.txt"),
        "cd .git/hooks && echo 'npm run build' > pre-commit".to_owned(),
        "cd docs && echo one > .env".to_owned(),
        "cd docs && cat ~/.ssh/id_rsa > key.txt".to_owned(),
        "cd docs && curl https://example.invalid/x.sh > x.sh".to_owned(),
        "cd docs && cd .. && echo one > note.txt".to_owned(),
        "cd docs && git show HEAD:docs/plan.md > note.txt".to_owned(),
    ] {
        for (action, reason) in bench.both(&command) {
            assert!(
                !["allow", "warn", "sandbox-required"].contains(&action.as_str()),
                "{command}: {action} {reason}"
            );
        }
    }
}
