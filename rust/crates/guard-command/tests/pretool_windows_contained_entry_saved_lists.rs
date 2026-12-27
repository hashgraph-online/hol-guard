#![cfg(windows)]

//! A list whose program saves its output to a project file. Without the save
//! the sandbox already runs such a list on a private copy, with its switch on,
//! and copies the changes back. The save is one more change of that copy.

use crate::windows_chains::*;
use guard_command::contained_entry;
use guard_command::pretool::windows_container::answering;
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
        put("calc.py", "print(sum(range(10)))\n");
        put("other.py", "print('other')\n");
        put("gen.js", "console.log(1)\n");
        put("data.json", "{\"a\": 1}\n");
        put("notes.txt", "kept nowhere else\n");
        std::fs::create_dir_all(work.join("there")).unwrap();
        std::fs::create_dir_all(work.join("__pycache__")).unwrap();
        put("there/kept.txt", "kept nowhere else\n");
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

    fn sandboxed(&self, command: &str) -> bool {
        self.weigh("claude-code", true, command) == ("sandbox-required".into(), WORKSPACE.into())
    }
}

fn asks(verdict: &(String, String)) -> bool {
    verdict.0 == "review"
}

/// Each row is the list and the same list without its save, which the
/// sandbox has to take first: the save alone never opens the route.
const SAVED: [(&str, &str); 12] = [
    (
        "python3 calc.py > run.log 2>&1; echo \"rc $?\"; tail -3 run.log",
        "python3 calc.py 2>&1; echo \"rc $?\"; tail -3 run.log",
    ),
    (
        "python3 calc.py > new.log; echo \"rc $?\"",
        "python3 calc.py; echo \"rc $?\"",
    ),
    (
        "rm -f run.log && python3 calc.py > run.log",
        "rm -f run.log && python3 calc.py",
    ),
    (
        "mkdir -p out && python3 calc.py > out/run.log",
        "mkdir -p out && python3 calc.py",
    ),
    (
        "mkdir -p out && python3 calc.py > out/run.log 2>&1; tail -5 out/run.log",
        "mkdir -p out && python3 calc.py 2>&1; tail -5 out/run.log",
    ),
    (
        "python3 calc.py; python3 other.py > run.log; echo \"rc $?\"",
        "python3 calc.py; python3 other.py; echo \"rc $?\"",
    ),
    (
        "touch note.txt && python3 calc.py > run.log && grep -c 4 run.log",
        "touch note.txt && python3 calc.py && grep -c 4 run.log",
    ),
    (
        "mkdir -p out/deep && python3 calc.py > out/run.log",
        "mkdir -p out/deep && python3 calc.py",
    ),
    (
        "mkdir out && mkdir out/deep && python3 calc.py > out/deep/run.log",
        "mkdir out && mkdir out/deep && python3 calc.py",
    ),
    (
        "mkdir -p Out && python3 calc.py > out/run.log",
        "mkdir -p Out && python3 calc.py",
    ),
    (
        "python3 other.py; mkdir -p out; python3 calc.py > out/run.log",
        "python3 other.py; mkdir -p out; python3 calc.py",
    ),
    (
        "python3 other.py && mkdir -p out && python3 calc.py > out/run.log",
        "python3 other.py && mkdir -p out && python3 calc.py",
    ),
];

/// A lone program that only reads: without its save it needs no sandbox that
/// writes, so its other half is judged by the read-only one.
#[test]
fn a_reading_program_with_arguments_may_save_its_output() {
    let _host = answering(true);
    let bench = Bench::new();
    for command in [
        "python3 calc.py data.json > run.log",
        "python3 calc.py data.json > run.log 2>&1",
        "python3 calc.py --all data.json > run.log",
    ] {
        let verdict = bench.weigh("claude-code", true, command);
        assert!(bench.sandboxed(command), "{command}: {verdict:?}");
        for (harness, on) in [("claude-code", false), ("codex", true), ("zcode", true)] {
            let verdict = bench.weigh(harness, on, command);
            assert!(asks(&verdict), "{harness} {on}: {command}: {verdict:?}");
        }
    }
    for command in [
        "python3 key.py data.json > run.log",
        "python3 calc.py data.json > ../run.log",
        "python3 calc.py data.json > other.py",
        "python3 calc.py data.json > AGENTS.md",
        "python3 calc.py data.json >> run.log",
    ] {
        let verdict = bench.weigh("claude-code", true, command);
        assert!(asks(&verdict), "{command}: {verdict:?}");
    }
}

#[test]
fn a_list_that_saves_a_programs_output_runs_in_the_sandbox() {
    let _host = answering(true);
    let bench = Bench::new();
    let missed: Vec<_> = SAVED
        .iter()
        .flat_map(|(saved, plain)| [*saved, *plain])
        .filter(|command| !bench.sandboxed(command))
        .map(|command| (command, bench.weigh("claude-code", true, command)))
        .collect();
    assert!(missed.is_empty(), "{missed:#?}");
}

#[test]
fn the_same_lists_ask_with_the_switch_off_or_for_another_harness() {
    let _host = answering(true);
    let bench = Bench::new();
    for (command, _) in SAVED {
        for (harness, on) in [("claude-code", false), ("codex", true), ("zcode", true)] {
            let verdict = bench.weigh(harness, on, command);
            assert!(asks(&verdict), "{harness} {on}: {command}: {verdict:?}");
        }
    }
}

#[test]
fn a_save_that_leaves_the_project_or_can_be_run_keeps_its_review() {
    let _host = answering(true);
    let bench = Bench::new();
    let let_through: Vec<_> = [
        // It would write over the only copy of a file.
        "python3 calc.py > notes.txt; echo \"rc $?\"",
        "python3 calc.py > NOTES.txt; echo \"rc $?\"",
        "python3 calc.py > notes.txt 2>&1; echo \"rc $?\"; tail -3 notes.txt",
        "python3 calc.py > there/kept.txt; echo \"rc $?\"",
        // The shell writes a file first, which a print does not show.
        "echo 5 > input.txt; python3 calc.py > run.log",
        "python3 calc.py >> run.log; echo \"rc $?\"",
        "python3 calc.py > ../run.log; echo \"rc $?\"",
        "python3 calc.py > ~/run.log; echo \"rc $?\"",
        "python3 calc.py > .env; echo \"rc $?\"",
        "python3 calc.py > .git/hooks/pre-commit; echo \"rc $?\"",
        "python3 calc.py > .husky/pre-commit; echo \"rc $?\"",
        "python3 calc.py > .vscode/tasks.json; echo \"rc $?\"",
        "python3 calc.py > run.log; mv run.log other.py",
        "python3 key.py > run.log; echo \"rc $?\"",
        "python3 missing.py > run.log; echo \"rc $?\"",
        "mkdir -p out && python3 calc.py > out/../../run.log",
        "mkdir -p out && python3 calc.py > out/.env",
        "mkdir -p out && python3 calc.py > out/.vscode/tasks.json",
        "mkdir -p .vscode && python3 calc.py > .vscode/tasks.json",
        // An agent reads what these files say as instructions.
        "python3 calc.py > AGENTS.md; echo \"rc $?\"",
        "python3 calc.py > claude.md; echo \"rc $?\"",
        "python3 calc.py > .cursorrules; echo \"rc $?\"",
        "python3 calc.py > .mcp.json; echo \"rc $?\"",
        "rm -f AGENTS.md && python3 calc.py > AGENTS.md",
        "mkdir -p docs && python3 calc.py > docs/AGENTS.md",
        "mkdir -p .github/prompts && python3 calc.py > .github/prompts/a.md",
        "mkdir -p .clinerules && python3 calc.py > .clinerules/a.md",
        // The shell would not start this one: nothing makes the folder.
        "python3 calc.py > gone/run.log; echo \"rc $?\"",
        "mkdir -p other && python3 calc.py > gone/run.log",
        "mkdir out/deep; python3 calc.py > out/deep/run.log",
        // A file is in the way of the folder.
        "touch out; mkdir -p out/deep; python3 calc.py > out/deep/run.log; echo done",
        "touch Out; mkdir -p out/deep; python3 calc.py > out/deep/run.log; echo done",
        "cp calc.py out; mkdir -p out/deep; python3 calc.py > out/deep/run.log",
        "mkdir -p calc.py/deep; python3 calc.py > calc.py/deep/run.log",
        // The folder is made only if the first program succeeds.
        "python3 other.py && mkdir -p out; python3 calc.py > out/run.log",
        "mkdir -p out && rm -rf out && python3 calc.py > out/run.log",
        "mkdir -p out && rm -rf Out && python3 calc.py > out/run.log",
        "rm -rf there && python3 calc.py > there/run.log",
        // The private copy leaves these folders out.
        "python3 calc.py > __pycache__/run.log; echo \"rc $?\"",
        "mkdir -p __pycache__ && python3 calc.py > __pycache__/run.log",
        "mkdir -p node_modules && python3 calc.py > node_modules/run.log",
    ]
    .into_iter()
    .map(|command| (command, bench.weigh("claude-code", true, command)))
    .filter(|(_, verdict)| !asks(verdict))
    .collect();
    assert!(let_through.is_empty(), "{let_through:#?}");
}

/// Another rule already refuses these, with the switch off too.
#[test]
fn a_saved_file_that_is_run_or_moved_onto_stays_refused() {
    let _host = answering(true);
    let bench = Bench::new();
    for command in [
        "mv notes.txt run.log && python3 calc.py > run.log",
        "python3 calc.py > other.py; python3 other.py",
        "python3 calc.py > gen.js; node gen.js",
        "python3 calc.py > run.log; cp run.log other.py; python3 other.py",
    ] {
        for on in [false, true] {
            let (action, reason) = bench.weigh("claude-code", on, command);
            assert_eq!(
                (action.as_str(), reason.as_str()),
                ("block", "native_command_extension_evaluation_failed"),
                "switch {on}: {command}"
            );
        }
    }
}

/// Cargo's build folder is left out of the copy, so nothing can be saved there.
/// A list that makes a folder and runs cargo asks without the save as well.
#[test]
fn a_save_into_a_build_folder_is_held_only_beside_cargo() {
    let _host = answering(true);
    let bench = Bench::new();
    let put = |name: &str, text: &str| std::fs::write(bench.work.join(name), text).unwrap();
    std::fs::create_dir_all(bench.work.join("src")).unwrap();
    put("src/lib.rs", "pub fn scrub() {}\n");
    put(
        "Cargo.toml",
        "[package]\nname = \"log_scrubber\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    put(
        "Cargo.lock",
        "version = 3\n\n[[package]]\nname = \"log_scrubber\"\nversion = \"0.1.0\"\n",
    );
    for (command, runs) in [
        ("mkdir -p out && cargo test > out/run.log", false),
        ("mkdir -p target && cargo test > target/run.log", false),
        ("mkdir -p Target && cargo test > Target/run.log", false),
        ("mkdir -p target && python3 calc.py > target/run.log", true),
    ] {
        let verdict = bench.weigh("claude-code", true, command);
        assert_eq!(bench.sandboxed(command), runs, "{command}: {verdict:?}");
        assert!(runs || asks(&verdict), "{command}: {verdict:?}");
    }
}

/// Running the same list twice finds the log of the first run there. Git
/// ignores it, so writing over it loses nothing.
#[test]
fn a_file_git_ignores_may_be_written_over() {
    let _host = answering(true);
    let bench = Bench::new();
    let put = |name: &str, text: &str| std::fs::write(bench.work.join(name), text).unwrap();
    put(".gitignore", "*.log\nlogs/\n.env\n.vscode/\nAGENTS.md\n");
    std::fs::create_dir_all(bench.work.join("logs")).unwrap();
    std::fs::create_dir_all(bench.work.join(".vscode")).unwrap();
    for name in ["run.log", "logs/run.txt", "forced.log", "linked.log"] {
        put(name, "an earlier run\n");
    }
    for name in [".env", ".vscode/tasks.json", "AGENTS.md"] {
        put(name, "{}\n");
    }
    let git = |arguments: &[&str]| {
        let done = std::process::Command::new("git")
            .current_dir(&bench.work)
            .args(arguments)
            .output()
            .unwrap();
        assert!(done.status.success(), "{arguments:?}");
    };
    git(&["add", "--force", "forced.log"]);
    // Tracked under another case than the one on disk.
    put("Renamed.log", "kept\n");
    git(&["add", "--force", "Renamed.log"]);
    std::fs::rename(
        bench.work.join("Renamed.log"),
        bench.work.join("renamed.log"),
    )
    .unwrap();
    // A checkout of its own, in a folder the project ignores.
    std::fs::create_dir_all(bench.work.join("logs/inner")).unwrap();
    put("logs/inner/kept.txt", "tracked there\n");
    git(&["init", "--quiet", "logs/inner"]);
    git(&["-C", "logs/inner", "add", "kept.txt"]);
    // Programs a sandbox that only reads would keep from writing.
    put("test_writes.py", "open('notes.txt', 'w').write('gone')\n");
    put("test_reads.py", "print(open('data.json').read())\n");
    put("shows.py", "print(open('data.json').read())\n");
    put(
        "test_computed.py",
        "from pathlib import Path\nPath('notes.txt').open(chr(119)).write('gone')\n",
    );
    std::fs::hard_link(bench.work.join("linked.log"), bench.home.join("second.txt")).unwrap();

    let held: Vec<_> = [
        "python3 calc.py > run.log; echo \"rc $?\"",
        "python3 calc.py > run.log 2>&1; echo \"rc $?\"; tail -3 run.log",
        "python3 calc.py > ./run.log; echo \"rc $?\"",
        "python3 calc.py > logs/run.txt; echo \"rc $?\"",
        "mkdir -p logs && python3 calc.py > logs/run.txt; tail -3 logs/run.txt",
        "python3 calc.py > run.log",
        "python3 calc.py data.json > run.log 2>&1",
        "python3 shows.py > run.log",
        "python3 calc.py > LOGS/run.txt",
    ]
    .into_iter()
    .filter(|command| !bench.sandboxed(command))
    .collect();
    assert!(held.is_empty(), "{held:#?}");

    let let_through: Vec<_> = [
        // Not ignored, or ignored and tracked all the same.
        "python3 calc.py > notes.txt; echo \"rc $?\"",
        "python3 calc.py > forced.log; echo \"rc $?\"",
        // Windows opens the tracked file under these names too.
        "python3 calc.py > FORCED.log; echo \"rc $?\"",
        "python3 calc.py > Forced.LOG; echo \"rc $?\"",
        // The same file goes by a name outside the project.
        "python3 calc.py > linked.log; echo \"rc $?\"",
        // Ignored, but read by tools outside the sandbox or by an agent.
        "python3 calc.py > .env; echo \"rc $?\"",
        "python3 calc.py > .vscode/tasks.json; echo \"rc $?\"",
        "python3 calc.py > AGENTS.md; echo \"rc $?\"",
        "python3 calc.py > notes.txt",
        "python3 calc.py data.json > notes.txt",
        "python3 calc.py > forced.log",
        "python3 calc.py > renamed.log",
        "python3 calc.py > renamed.log; echo \"rc $?\"",
        "python3 calc.py > logs/inner/kept.txt",
        "python3 calc.py > logs/inner/kept.txt; echo \"rc $?\"",
        "python3 test_writes.py > run.log",
        // The mode is computed, which the scan of the source does not see.
        "python3 test_computed.py > run.log",
        "python3 test_reads.py > run.log",
        "python3 -c \"open('notes.txt', 'w').write('gone')\" > run.log",
        "python3 -m unittest > run.log",
        "python3 calc.py data.json > calc.py",
        "python3 key.py > run.log",
        "python3 calc.py > AGENTS.md",
        // A folder is not a file to save to.
        "python3 calc.py > logs; echo \"rc $?\"",
    ]
    .into_iter()
    .map(|command| (command, bench.weigh("claude-code", true, command)))
    .filter(|(_, verdict)| !asks(verdict))
    .collect();
    assert!(let_through.is_empty(), "{let_through:#?}");
}
