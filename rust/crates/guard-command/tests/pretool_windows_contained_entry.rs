#![cfg(windows)]

//! Contained entry on Windows: a list whose check ran out of time runs whole
//! on a private copy once the harness's switch is on. Everything Guard holds
//! for harm, and every text the step reader cannot read, keeps its review.

#[path = "windows_chains/mod.rs"]
mod windows_chains;

use guard_command::pretool::windows_container::answering;
use guard_command::pretool::{evaluate_pre_tool_envelope_with_execution_context, PathContext};
use guard_command::{contained_box_refusal, contained_entry};
use guard_contracts::PreToolResultV1;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_chains::*;

const HARNESS: &str = "claude-code";
const RUN: &str = "node node_modules/jest/bin/jest.js";
const BUILD: &str = "cd dashboard && ./node_modules/.bin/vite build";
const LOGGED: &str = "node node_modules/jest/bin/jest.js > calc.log 2>&1";
const TIMED_OUT: &str = "native_command_extension_evaluation_timed_out";

struct Bench {
    _fixture: tempfile::TempDir,
    guard_home: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
}

impl Bench {
    fn new() -> Self {
        let (_fixture, home, work, _) = project();
        let guard_home = tempfile::tempdir().unwrap();
        let bench = Self {
            _fixture,
            guard_home,
            home,
            work,
        };
        bench.switch(true);
        bench
    }

    /// The folder that holds the project and its neighbour.
    fn beside(&self) -> String {
        self.home.to_str().unwrap().replace('\\', "/")
    }

    fn switch(&self, on: bool) {
        let names = on.then(|| HARNESS.to_owned()).into_iter().collect();
        let gate = contained_entry::Gate::new(names).unwrap();
        contained_entry::write(self.guard_home.path(), &gate).unwrap();
    }

    fn weigh(&self, command: &str, late: bool) -> PreToolResultV1 {
        let deadline = late.then(|| Instant::now() - Duration::from_secs(1));
        evaluate_pre_tool_envelope_with_execution_context(
            HARNESS,
            "PreToolUse",
            &json!({"tool_name": "Bash", "tool_input": {"command": command}}),
            Some(&default_controls()),
            deadline,
            PathContext {
                home_dir: self.home.to_str(),
                guard_home: self.guard_home.path().to_str(),
                cwd: self.work.to_str(),
                ..PathContext::default()
            },
            None,
        )
    }

    /// The decision that lets `command` into the box, or the last one. The
    /// screens after a late check have a short clock of their own, which a
    /// busy machine can use up; the review then stands, so it is asked again.
    fn entering(&self, command: &str, late: bool) -> PreToolResultV1 {
        (0..20)
            .map(|_| self.weigh(command, late))
            .find(boxed)
            .unwrap_or_else(|| self.weigh(command, late))
    }

    /// The decision with the switch off, then on.
    fn both(&self, command: &str, late: bool) -> [PreToolResultV1; 2] {
        [false, true].map(|on| {
            self.switch(on);
            self.weigh(command, late)
        })
    }
}

fn boxed(result: &PreToolResultV1) -> bool {
    result.minimum_action == "sandbox-required" && result.reason_code == WORKSPACE
}

#[test]
fn a_list_whose_check_ran_out_of_time_enters_only_with_the_switch_on() {
    let _host = answering(true);
    let bench = Bench::new();
    let beside = bench.beside();
    for command in [
        RUN.to_owned(),
        format!("{RUN} 2>&1 | tail -5"),
        BUILD.to_owned(),
        format!("cd {beside}/other-project && {RUN}"),
    ] {
        bench.switch(false);
        let off = bench.weigh(&command, true);
        bench.switch(true);
        let on = bench.entering(&command, true);
        assert_eq!(off.minimum_action, "review", "{command}");
        assert_eq!(off.reason_code, TIMED_OUT, "{command}");
        assert!(boxed(&on), "{command}: {on:?}");
        assert_eq!(on.reason, contained_entry::UNFINISHED_ENTRY_REASON);
    }
}

/// The switch changes no decision for a command held for what it does.
#[test]
fn a_harmful_list_keeps_the_decision_it_has_with_the_switch_off() {
    let _host = answering(true);
    let bench = Bench::new();
    let beside = bench.beside();
    std::fs::write(bench.work.join(".env"), "KEEP=1").unwrap();
    std::fs::write(bench.work.join("kept.txt"), "work").unwrap();
    for command in [
        // Written outside the root.
        format!("{RUN} > ../out.txt"),
        format!("{RUN} --outputFile={beside}/out.txt"),
        // A folder beside this one, reached by a step up from the root.
        format!("cd ../other-project && {RUN}"),
        "rm -rf ../other-project".to_owned(),
        // A credential name.
        format!("{RUN} && rm .env"),
        format!("{RUN} && cat .env"),
        // Git's own data.
        format!("{RUN} && rm -rf .git/hooks"),
        // The tree itself.
        "rm -rf .".to_owned(),
        format!("{RUN} && rm -rf ."),
        // Work Git does not hold.
        "rm -rf kept.txt".to_owned(),
        // A program started through a second shell.
        format!("bash -c '{RUN}'"),
        format!("cmd /c \"{RUN}\""),
        format!("powershell -Command \"{RUN}\""),
        // A review the sandbox does not answer.
        format!("{RUN} && git push --force"),
        "npm install left-pad".to_owned(),
    ] {
        for late in [false, true] {
            let [off, on] = bench.both(&command, late);
            assert!(!boxed(&on), "{command} (late: {late}): {on:?}");
            assert_eq!(on.minimum_action, off.minimum_action, "{command}");
            assert_eq!(on.reason_code, off.reason_code, "{command}");
            assert_ne!(on.minimum_action, "allow", "{command}");
        }
    }
}

/// A refused launch has no buttons, so the next hook asks instead.
#[test]
fn a_refused_launch_is_reviewed_the_next_time() {
    let _host = answering(true);
    let bench = Bench::new();
    let guard_home = bench.guard_home.path();
    assert!(boxed(&bench.weigh(BUILD, false)));
    assert!(contained_box_refusal::record_command(
        guard_home,
        &bench.work,
        BUILD
    ));
    // It is also read without its redirect, which must not hide the note.
    assert!(boxed(&bench.weigh(LOGGED, false)));
    assert!(contained_box_refusal::record_command(
        guard_home,
        &bench.work,
        LOGGED
    ));
    for late in [false, true] {
        let result = bench.weigh(LOGGED, late);
        assert_eq!(
            result.minimum_action, "review",
            "{late} {}",
            result.reason_code
        );
    }
    let other = format!("{BUILD} && ./node_modules/.bin/vite build");
    for late in [false, true] {
        assert_eq!(bench.weigh(BUILD, late).minimum_action, "review");
        assert!(boxed(&bench.entering(&other, late)));
    }
    assert!(contained_box_refusal::record(guard_home, &bench.work));
    for late in [false, true] {
        assert_eq!(bench.weigh(&other, late).minimum_action, "review");
    }
    // With the switch off no list goes to the box, and the note is not read.
    bench.switch(false);
    assert!(boxed(&bench.weigh(&other, false)));
}

#[test]
fn a_host_that_cannot_start_the_container_keeps_the_review() {
    let _host = answering(false);
    let bench = Bench::new();
    let result = bench.weigh(RUN, true);
    assert_eq!(result.minimum_action, "review");
    assert_eq!(result.reason_code, TIMED_OUT);
    assert!(Path::new(&bench.work).exists());
}
