#![cfg(windows)]

//! A list whose program saves its output to a project file. It runs in the
//! workspace sandbox when the save loses nothing: the sandbox writes a private
//! copy, asks the same question again before it starts anything, and carries
//! the copy back only over a file that did not change meanwhile.

use crate::windows_chains::*;
use guard_command::contained_expectation::workspace_chain;
use guard_command::hook_responses::contained_execution_profile;
use guard_command::pretool::windows_container::answering;
use guard_command::pretool::windows_workspace::admitted;
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use guard_contracts::PreToolResultV1;
use serde_json::json;
use std::path::PathBuf;

pub struct Bench {
    _fixture: tempfile::TempDir,
    guard_home: tempfile::TempDir,
    pub home: PathBuf,
    pub work: PathBuf,
}

impl Default for Bench {
    fn default() -> Self {
        Self::new()
    }
}

impl Bench {
    pub fn new() -> Self {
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

    pub fn weigh(&self, harness: &str, on: bool, command: &str) -> (String, String) {
        let result = self.judge(harness, on, command);
        (result.minimum_action, result.reason_code)
    }

    pub fn judge(&self, harness: &str, on: bool, command: &str) -> PreToolResultV1 {
        set_switch(self.guard_home.path(), on);
        let environment = guard_contracts::GuardExecutionEnvironmentV1 {
            path: std::env::var("PATH").unwrap_or_default(),
            environment_digest: "0".repeat(64),
            home: Some(self.home.to_str().unwrap().to_owned()),
            ..Default::default()
        };
        evaluate_pre_tool_envelope_with_execution_context(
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
        )
    }

    pub fn sandboxed(&self, command: &str) -> bool {
        let result = self.judge("claude-code", true, command);
        let sandboxed =
            result.minimum_action == "sandbox-required" && result.reason_code == WORKSPACE;
        // An answer the runner cannot act on ends in an error, not in a run.
        assert!(!sandboxed || self.runs(command, &result), "{command}");
        sandboxed
    }

    /// Whether the runner reads a list in `command` under the route the
    /// answer names, as it does right before it starts the sandbox.
    fn runs(&self, command: &str, result: &PreToolResultV1) -> bool {
        let receipt = json!({
            "decision": result.decision,
            "policy_action": result.policy_action,
            "reason_code": result.reason_code,
            "reason": result.reason,
            "required_execution_profile": contained_execution_profile(&result.reason_code),
            "command_binding_digest": "bound",
        });
        let route = workspace_chain(receipt.as_object().unwrap()).unwrap();
        admitted(command, &self.work, self.home.to_str(), route == "boxed").is_some()
    }
}

pub fn asks(verdict: &(String, String)) -> bool {
    verdict.0 == "review"
}

/// Each row is a saved list and its form without the save, which has to earn
/// the sandbox on its own.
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

#[test]
fn a_saved_list_that_loses_nothing_runs_in_the_sandbox() {
    let _host = answering(true);
    let bench = Bench::new();
    for (saved, plain) in SAVED {
        assert!(
            bench.sandboxed(plain),
            "{plain}: {:?}",
            bench.weigh("claude-code", true, plain)
        );
        assert!(
            bench.sandboxed(saved),
            "{saved}: {:?}",
            bench.weigh("claude-code", true, saved)
        );
    }
}

/// The older contained reader already takes this exact longer shape.
#[test]
fn an_existing_saved_reader_route_keeps_its_containment() {
    let _host = answering(true);
    let bench = Bench::new();
    let command = "python3 calc.py > run.log 2>&1; tail -5 run.log";
    assert!(
        bench.sandboxed(command),
        "{command}: {:?}",
        bench.weigh("claude-code", true, command)
    );
}

/// Seeing a Remove step in a list is not proof that it removed the output.
/// Here a failing step may skip it before the unconditional save.
#[test]
fn a_skipped_or_failed_removal_never_proves_a_fresh_output_destination() {
    let _host = answering(true);
    let bench = Bench::new();
    std::fs::write(bench.work.join("fail.py"), "raise SystemExit(1)\n").unwrap();
    for command in [
        "python3 fail.py && rm -f notes.txt; python3 calc.py > notes.txt; echo \"rc $?\"",
        "python3 fail.py && rm -f there/kept.txt; python3 calc.py > there/kept.txt; echo \"rc $?\"",
        "rm there; python3 calc.py > there/kept.txt; echo \"rc $?\"",
    ] {
        let verdict = bench.weigh("claude-code", true, command);
        assert!(
            matches!(
                verdict.0.as_str(),
                "review" | "require-reapproval" | "block"
            ),
            "{command}: {verdict:?}"
        );
    }
    assert_eq!(
        std::fs::read_to_string(bench.work.join("notes.txt")).unwrap(),
        "kept nowhere else\n"
    );
    assert_eq!(
        std::fs::read_to_string(bench.work.join("there/kept.txt")).unwrap(),
        "kept nowhere else\n"
    );
}

#[test]
fn a_plain_workspace_spelling_keeps_prior_saved_reader_and_refusal() {
    let _host = answering(true);
    let mut bench = Bench::new();
    let original = bench.work.to_str().unwrap();
    let plain = original
        .strip_prefix(r"\\?\UNC\")
        .map(|suffix| format!(r"\\{suffix}"))
        .or_else(|| original.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or_else(|| original.to_owned());
    let plain = PathBuf::from(plain);
    assert!(plain.is_absolute());
    assert!(!plain.to_str().unwrap().starts_with(r"\\?\"));
    assert_eq!(
        plain.canonicalize().unwrap(),
        bench.work.canonicalize().unwrap()
    );
    bench.work = plain;
    assert!(bench.sandboxed("python3 calc.py > run.log 2>&1; tail -5 run.log"));
    assert!(bench.sandboxed("mkdir -p out && python3 calc.py > out/run.log"));
    for command in [
        "python3 calc.py > .env; echo \"rc $?\"",
        "python3 calc.py > notes.txt; echo \"rc $?\"",
    ] {
        let verdict = bench.weigh("claude-code", true, command);
        assert!(asks(&verdict), "{command}: {verdict:?}");
    }
    assert_eq!(
        std::fs::read_to_string(bench.work.join("notes.txt")).unwrap(),
        "kept nowhere else\n"
    );
}

#[test]
fn a_literal_secret_in_a_planned_saved_list_keeps_its_review() {
    let _host = answering(true);
    let bench = Bench::new();
    let literal = ["glsa_", "Q7mR2vY5hF9kD4cX8zN3sP6t"].concat();
    let plain = "python3 calc.py > run.log; echo okay";
    let command = plain.replace("okay", &literal);
    for text in [plain, command.as_str()] {
        assert!(guard_command::pretool::windows_workspace::split_boxed(
            text,
            &bench.work,
            bench.home.to_str()
        )
        .is_some());
    }
    for on in [false, true] {
        let verdict = bench.weigh("claude-code", on, &command);
        assert!(matches!(
            verdict.0.as_str(),
            "review" | "require-reapproval" | "block"
        ));
    }
    assert!(bench.sandboxed("python3 calc.py > run.log 2>&1; tail -5 run.log"));
    assert!(!bench.work.join("run.log").exists());
}

#[test]
fn a_hidden_protected_path_cannot_gain_saved_list_containment() {
    let _host = answering(true);
    let bench = Bench::new();
    let command = r#"bash -c 'F=~/.netrc; cat "$F"' > run.log; echo done"#;
    assert!(guard_command::pretool::windows_workspace::split_boxed(
        command,
        &bench.work,
        bench.home.to_str()
    )
    .is_none());
    for on in [false, true] {
        let verdict = bench.weigh("claude-code", on, command);
        assert!(
            matches!(
                verdict.0.as_str(),
                "review" | "require-reapproval" | "block"
            ),
            "{verdict:?}"
        );
    }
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

/// A build-output destination does not give the new saved-list route authority.
/// Cargo-specific copy eligibility remains checked separately at the planner.
#[test]
fn a_save_beside_cargo_or_into_a_build_folder_keeps_the_review() {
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
        ("mkdir -p target && python3 calc.py > target/run.log", false),
    ] {
        let verdict = bench.weigh("claude-code", true, command);
        assert_eq!(bench.sandboxed(command), runs, "{command}: {verdict:?}");
        assert!(runs || asks(&verdict), "{command}: {verdict:?}");
    }
}
