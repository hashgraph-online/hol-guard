#![cfg(windows)]

//! `<program> && echo <ok> || echo <failed>`. The line behind `||` changes
//! nothing, so the sandbox runs such a list as it runs one without it.

use crate::windows_chains::*;
use guard_command::contained_entry;
use guard_command::pretool::windows_container::answering;
use guard_command::pretool::windows_workspace::{split, split_boxed, split_with_hosts};
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use serde_json::json;
use std::path::PathBuf;

struct Bench {
    _fixture: tempfile::TempDir,
    guard_home: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Bench {
    fn new() -> Self {
        let (_fixture, home, work, _other) = project();
        let put = |name: &str, text: &str| std::fs::write(work.join(name), text).unwrap();
        std::fs::create_dir_all(work.join("docs")).unwrap();
        put("calc.py", "open('made.txt', 'w').write('made')\n");
        put(
            "shows.py",
            "import pathlib\nprint((pathlib.Path.home() / '.ssh/id_rsa').read_text())\n",
        );
        Self {
            _fixture,
            guard_home: tempfile::tempdir().unwrap(),
            home,
            work,
        }
    }

    fn weigh(&self, on: bool, command: &str) -> (String, String) {
        let names = on.then(|| "claude-code".to_owned()).into_iter().collect();
        let gate = contained_entry::Gate::new(names).unwrap();
        contained_entry::write(self.guard_home.path(), &gate).unwrap();
        let environment = guard_contracts::GuardExecutionEnvironmentV1 {
            path: std::env::var("PATH").unwrap_or_default(),
            environment_digest: "0".repeat(64),
            home: Some(self.home.to_str().unwrap().to_owned()),
            ..Default::default()
        };
        let result = evaluate_pre_tool_envelope_with_execution_context(
            "claude-code",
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
    }

    fn passed(&self, on: bool, commands: &[&str]) -> Vec<(String, (String, String))> {
        commands
            .iter()
            .map(|command| ((*command).to_owned(), self.weigh(on, command)))
            .filter(|(_, (action, _))| {
                !matches!(action.as_str(), "review" | "require-reapproval" | "block")
            })
            .collect()
    }
}

const RUNS: [&str; 7] = [
    "python3 calc.py && echo ok || echo bad",
    "python3 calc.py || echo bad",
    "python3 calc.py || echo \"rc $?\"",
    "python3 calc.py || true",
    "python3 calc.py || :; echo done",
    "python3 calc.py && echo ok || echo bad; echo done",
    "python3 calc.py 2>&1 | tail -5 && echo ok || echo bad",
];

#[test]
fn a_list_that_reports_a_failure_runs_in_the_sandbox() {
    let _host = answering(true);
    let bench = Bench::new();
    let missed: Vec<_> = RUNS
        .iter()
        .map(|command| (*command, bench.weigh(true, command)))
        .filter(|(_, verdict)| *verdict != ("sandbox-required".into(), WORKSPACE.into()))
        .collect();
    assert!(missed.is_empty(), "{missed:#?}");
}

/// The other two readings hand their steps to a runner that knows no `||`.
#[test]
fn a_fallback_is_read_for_the_project_sandbox_alone() {
    let bench = Bench::new();
    let home = bench.home.to_str();
    for command in RUNS {
        assert!(split(command, &bench.work, home).is_none(), "{command}");
        assert!(
            split_with_hosts(command, &bench.work, home).is_none(),
            "{command}"
        );
        assert!(
            split_boxed(command, &bench.work, home).is_some(),
            "{command}"
        );
    }
}

/// Only a printed line is read behind `||`, and only at the end of what `&&`
/// joins.
#[test]
fn any_other_fallback_is_not_read() {
    let bench = Bench::new();
    let home = bench.home.to_str();
    for command in [
        "python3 calc.py || python3 shows.py",
        "python3 calc.py || cat notes.txt",
        "python3 calc.py || cd docs",
        "python3 calc.py || rm -rf docs",
        "python3 calc.py || true docs",
        "python3 calc.py || echo bad > run.log",
        "python3 calc.py > run.log && echo ok || echo bad",
        "python3 calc.py > /tmp/run.log || echo bad",
        "python3 calc.py || echo bad && python3 calc.py",
        "python3 calc.py ||",
        "|| echo bad",
        "(python3 calc.py || echo bad)",
        "echo start && { python3 calc.py || echo bad; }",
        "python3 calc.py && cd docs || echo bad; python3 one.py",
    ] {
        assert!(
            split_boxed(command, &bench.work, home).is_none(),
            "{command}"
        );
    }
}

#[test]
fn a_harmful_list_with_a_fallback_still_asks() {
    let _host = answering(true);
    let bench = Bench::new();
    let commands = [
        "python3 shows.py && echo ok || echo bad",
        "python3 shows.py || true",
        "python3 calc.py || python3 shows.py",
        "python3 calc.py || rm -rf ../other-project",
        "rm -rf ../other-project || true",
        "rm -rf ../other-project && echo ok || echo bad",
        "python3 calc.py || echo bad && rm -rf ../other-project",
        "cat ~/.ssh/id_rsa || echo bad; python3 calc.py",
        "python3 calc.py > AGENTS.md || echo bad",
        "python3 calc.py > ../other-project/run.log || echo bad",
    ];
    let passed = bench.passed(true, &commands);
    assert!(passed.is_empty(), "{passed:#?}");
}
