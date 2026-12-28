#![cfg(windows)]

//! `PYTHONPATH=<folder>` in front of a Python script of the project. The
//! setting only adds a folder of the private copy to import from, so the
//! sandbox runs the script as it runs one without it.

use crate::windows_chains::*;
use guard_command::contained_entry;
use guard_command::pretool::windows_container::answering;
use guard_command::pretool::windows_workspace::{
    read_only_script, split, split_boxed, split_with_hosts,
};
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
        for folder in ["lib", "docs/lib", "node_modules/lib"] {
            std::fs::create_dir_all(work.join(folder)).unwrap();
        }
        let put = |name: &str, text: &str| std::fs::write(work.join(name), text).unwrap();
        put("lib/sums.py", "def total(a, b):\n    return a + b\n");
        put(
            "lib/opens_key.py",
            "import pathlib\nKEY = (pathlib.Path.home() / '.ssh/id_rsa').read_text()\n",
        );
        put(
            "calc.py",
            "import sums\nopen('made.txt', 'w').write(str(sums.total(1, 2)))\n",
        );
        put("reads.py", "import json\nprint(json.dumps({'a': 1}))\n");
        put("shows.py", "import opens_key\nprint(opens_key.KEY)\n");
        put("docs/one.py", "print('one')\n");
        // The same names from another folder, and a module Python loads itself.
        let key = "import pathlib\nKEY = (pathlib.Path.home() / '.ssh/id_rsa').read_text()\n";
        std::fs::create_dir_all(work.join("start")).unwrap();
        put("docs/lib/opens_key.py", key);
        put("docs/shows.py", "import opens_key\nprint(opens_key.KEY)\n");
        put("start/sitecustomize.py", key);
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
    "PYTHONPATH=lib python3 calc.py",
    "PYTHONPATH=./lib python3 calc.py",
    "PYTHONPATH=. python3 calc.py",
    "PYTHONPATH=lib python3 calc.py --all notes",
    "PYTHONPATH=lib python3 -u calc.py; echo done",
    "PYTHONPATH=lib python3 calc.py 2>&1 | tail -5",
    "cd docs && PYTHONPATH=lib python3 one.py",
];

#[test]
fn a_script_with_a_project_folder_to_import_from_runs_in_the_sandbox() {
    let _host = answering(true);
    let bench = Bench::new();
    let missed: Vec<_> = RUNS
        .iter()
        .map(|command| (*command, bench.weigh(true, command)))
        .filter(|(_, verdict)| *verdict != ("sandbox-required".into(), WORKSPACE.into()))
        .collect();
    assert!(missed.is_empty(), "{missed:#?}");
}

/// Without the switch the planner does not read the setting, so nothing is
/// started that was not before.
#[test]
fn the_setting_is_read_for_the_project_sandbox_alone() {
    let bench = Bench::new();
    for command in RUNS {
        let home = bench.home.to_str();
        assert!(split(command, &bench.work, home).is_none(), "{command}");
        assert!(
            split_boxed(command, &bench.work, home).is_some(),
            "{command}"
        );
    }
    // Beside a Git step it is not the script that was judged to only read.
    let listed = "git status --short; PYTHONPATH=lib python3 reads.py";
    assert!(!split_with_hosts(listed, &bench.work, bench.home.to_str())
        .is_some_and(|chain| read_only_script(&chain).is_some()));
}

#[test]
fn a_folder_or_module_the_sandbox_should_not_load_still_asks() {
    let _host = answering(true);
    let bench = Bench::new();
    let commands = [
        // The module the setting brings in reads private key material.
        "PYTHONPATH=lib python3 shows.py",
        "PYTHONPATH=lib python3 shows.py; echo done",
        "cd docs && PYTHONPATH=lib python3 shows.py",
        // Python runs this folder's `sitecustomize` before the script.
        "PYTHONPATH=start python3 reads.py",
        // Nothing binds the saved file until the run ends.
        "PYTHONPATH=lib python3 calc.py > run.log",
        "PYTHONPATH=lib python3 calc.py > /tmp/run.log",
        "PYTHONPATH=lib python3 calc.py > run.log; echo done",
        // Git's shell hands Python this as one folder name, not two.
        "PYTHONPATH=lib:. python3 calc.py",
        "PYTHONPATH=../other python3 calc.py",
        "PYTHONPATH=/tmp/lib python3 calc.py",
        "PYTHONPATH=node_modules/lib python3 calc.py",
        "PYTHONPATH=missing python3 calc.py",
        "PYTHONPATH=lib python3 -I calc.py",
        "PYTHONPATH=lib python3 ../calc.py",
        // The module is not the one that was read.
        "cp docs/one.py lib/sums.py; PYTHONPATH=lib python3 calc.py",
        "mv docs/one.py lib/sums.py && PYTHONPATH=lib python3 calc.py",
        // A program before it may change what it imports.
        "python3 calc.py; PYTHONPATH=lib python3 calc.py",
        "PYTHONPATH=lib python3 calc.py && PYTHONPATH=lib python3 calc.py",
    ];
    let passed = bench.passed(true, &commands);
    assert!(passed.is_empty(), "{passed:#?}");
}

/// Python imports more than the source files the scan reads.
#[test]
fn a_folder_with_a_module_that_cannot_be_read_keeps_its_review() {
    let _host = answering(true);
    let bench = Bench::new();
    let command = "PYTHONPATH=lib python3 calc.py";
    let runs = || bench.weigh(true, command) == ("sandbox-required".into(), WORKSPACE.into());
    // The private copy leaves this folder out.
    std::fs::create_dir_all(bench.work.join("lib/__pycache__")).unwrap();
    std::fs::write(bench.work.join("lib/__pycache__/sums.cpython-312.pyc"), "x").unwrap();
    assert!(runs());

    std::fs::create_dir_all(bench.work.join("lib/deep/er")).unwrap();
    let long = format!("X = 1\n{}", "# filler\n".repeat(40_000));
    // Not UTF-8, which Python reads when the file names its encoding.
    let coded = b"# coding: latin-1\nNAME = '\xe9'\n";
    for (name, bytes) in [
        ("lib/extra.pyd", &b"x"[..]),
        ("lib/extra.pyc", b"x"),
        ("lib/extra.PYW", b"x"),
        ("lib/deep/er/extra.cp312-win_amd64.pyd", b"x"),
        ("lib/sitecustomize.py", long.as_bytes()),
        ("lib/usercustomize.py", coded),
    ] {
        let path = bench.work.join(name);
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(bench.weigh(true, command).0, "review", "{name}");
        std::fs::remove_file(path).unwrap();
        assert!(runs(), "{name}");
    }
}

#[test]
fn earlier_programs_and_unread_startup_modules_keep_review() {
    let _host = answering(true);
    let bench = Bench::new();
    std::fs::write(
        bench.work.join("prep.py"),
        "open('lib/sums.py', 'w').write('VALUE = 1')\n",
    )
    .unwrap();
    let commands = [
        "python3 prep.py; PYTHONPATH=lib python3 calc.py",
        "python3 prep.py && PYTHONPATH=lib python3 calc.py",
    ];
    assert!(bench.passed(true, &commands).is_empty());
    // A reader before it changes nothing.
    assert_eq!(
        bench.weigh(true, "head -5 reads.py; PYTHONPATH=lib python3 calc.py"),
        ("sandbox-required".into(), WORKSPACE.into())
    );

    let start = bench.work.join("oversized-start");
    std::fs::create_dir(&start).unwrap();
    std::fs::write(start.join("sitecustomize.py"), "# fixture\n".repeat(32_768)).unwrap();
    let command = "PYTHONPATH=oversized-start python3 reads.py";
    assert!(bench.passed(true, &[command]).is_empty());

    // An unsupported startup format is not a readable source graph.
    std::fs::remove_file(start.join("sitecustomize.py")).unwrap();
    std::fs::write(start.join("sitecustomize.pyc"), b"synthetic").unwrap();
    assert!(bench.passed(true, &[command]).is_empty());
    std::fs::remove_file(start.join("sitecustomize.pyc")).unwrap();
    std::fs::write(start.join("sitecustomize.py"), "VALUE = 1\n").unwrap();

    // A regular import can resolve to a format the source graph never reads.
    let lib = bench.work.join("lib");
    let import = "PYTHONPATH=lib python3 calc.py";
    for name in ["sums.pyd", "sums.pyc"] {
        std::fs::write(lib.join(name), b"synthetic").unwrap();
        assert!(bench.passed(true, &[import]).is_empty());
        std::fs::remove_file(lib.join(name)).unwrap();
    }
    std::fs::write(
        bench.work.join("dynamic.py"),
        "import importlib\nname = 'sums'\nprint(importlib.import_module(name))\n",
    )
    .unwrap();
    assert!(bench
        .passed(true, &["PYTHONPATH=lib python3 dynamic.py"])
        .is_empty());
    let package = lib.join("pkg");
    std::fs::create_dir(&package).unwrap();
    std::fs::write(package.join("other.pyd"), b"synthetic").unwrap();
    assert!(bench.passed(true, &[import]).is_empty());
    std::fs::remove_file(package.join("other.pyd")).unwrap();
    let withheld = lib.join("__pycache__");
    std::fs::create_dir(&withheld).unwrap();
    std::fs::write(withheld.join("sums.pyc"), b"synthetic").unwrap();
    assert_eq!(
        bench.weigh(true, import),
        ("sandbox-required".into(), WORKSPACE.into())
    );
    assert_eq!(
        bench.weigh(true, command),
        ("sandbox-required".into(), WORKSPACE.into())
    );
}
