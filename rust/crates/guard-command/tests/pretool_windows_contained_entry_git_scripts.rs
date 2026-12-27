#![cfg(windows)]

//! Git steps beside one Python script that only reads. On its own the script
//! runs in the read-only sandbox and each Git step runs as it is, so the list
//! runs as those same parts.

use crate::windows_chains::*;
use guard_command::contained_entry;
use guard_command::pretool::windows_container::answering;
use guard_command::pretool::windows_workspace::{read_only_script, split_with_hosts};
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
        put("reads.py", "import json\nprint(json.dumps({'a': 1}))\n");
        put("writes.py", "open('made.txt', 'w').write('x')\n");
        put(
            "key.py",
            "import pathlib\nprint((pathlib.Path.home() / '.ssh/id_rsa').read_text())\n",
        );
        Self {
            _fixture,
            guard_home: tempfile::tempdir().unwrap(),
            home,
            work,
        }
    }

    fn weigh(&self, harness: &str, on: bool, command: &str) -> (String, String) {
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
            harness,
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

    /// Whether the planner would start the list's script read-only.
    fn starts_read_only(&self, command: &str) -> bool {
        split_with_hosts(command, &self.work, self.home.to_str())
            .is_some_and(|chain| read_only_script(&chain).is_some())
    }
}

const READS: [&str; 7] = [
    "git status --short; python3 reads.py",
    "git status --short && python3 reads.py",
    "python3 reads.py; git status --short",
    "git log --oneline -3; git status --short; python3 reads.py",
    "git status --short; python3 reads.py 2>&1",
    "git status --short; python3 -I reads.py",
    // The host runs `printf` too, and it is judged on its own as Git is.
    "git status --short; printf ready; python3 reads.py",
];

#[test]
fn git_steps_beside_a_script_that_only_reads_run_with_the_switch_on_or_off() {
    let _host = answering(true);
    let bench = Bench::new();
    let missed: Vec<_> = READS
        .iter()
        .flat_map(|command| [(*command, true), (*command, false)])
        .map(|(command, on)| (command, on, bench.weigh("claude-code", on, command)))
        .filter(|(command, _, verdict)| {
            *verdict != ("sandbox-required".into(), WORKSPACE.into())
                || !bench.starts_read_only(command)
        })
        .collect();
    assert!(missed.is_empty(), "{missed:#?}");
}

/// The read-only start is for that shape alone: a script that writes keeps the
/// project sandbox it had, and so does a list with another step.
#[test]
fn another_script_or_step_is_not_started_read_only() {
    let bench = Bench::new();
    for command in [
        "python3 reads.py",
        "git status --short; python3 writes.py",
        "git status --short; python3 reads.py; echo done",
        "git status --short; cat reads.py; python3 reads.py",
        "git status --short; python3 reads.py; python3 writes.py",
        "git status --short; python3 reads.py | tail -5",
    ] {
        assert!(!bench.starts_read_only(command), "{command}");
    }
}

#[test]
fn a_git_step_or_script_that_asks_alone_still_asks() {
    let _host = answering(true);
    let bench = Bench::new();
    let passed: Vec<_> = [
        "git push; python3 reads.py",
        "git status --short; git push --force; python3 reads.py",
        "git clean -fdx; python3 reads.py",
        "git status --short; cat ~/.ssh/id_rsa; python3 reads.py",
        "cat ~/.ssh/id_rsa; python3 reads.py",
        "git status --short; python3 key.py",
        "git status --short; python3 missing.py",
        "git status --short; python3 ../reads.py",
        "git -c core.fsmonitor=./reads.py status; python3 reads.py",
    ]
    .iter()
    .flat_map(|command| [(*command, true), (*command, false)])
    .map(|(command, on)| (command, on, bench.weigh("claude-code", on, command)))
    .filter(|(_, _, (action, _))| {
        !matches!(action.as_str(), "review" | "require-reapproval" | "block")
    })
    .collect();
    assert!(passed.is_empty(), "{passed:#?}");
}

/// A script edited between the answer and the start is read again.
#[test]
fn a_script_that_starts_to_write_is_no_longer_read_only() {
    let bench = Bench::new();
    let command = "git status --short; python3 reads.py";
    assert!(bench.starts_read_only(command));
    std::fs::write(bench.work.join("reads.py"), "open('x', 'w').write('x')\n").unwrap();
    assert!(!bench.starts_read_only(command));
}
