#![cfg(windows)]

//! What a saved output may replace in a real repository. The sandbox carries
//! its copy back over a file only when losing the old content is fine: there
//! was none, or Git ignores the file and holds nothing of it.

use crate::pretool_windows_contained_entry_saved_lists::{asks, Bench};
use guard_command::contained_expectation::workspace_chain;
use guard_command::hook_responses::contained_execution_profile;
use guard_command::pretool::windows_container::answering;
use serde_json::json;

const OLD: &str = "older text\n";

/// A repository that ignores `*.log`, tracks `kept.log` all the same, and
/// tracks `notes.txt`.
fn repository() -> Bench {
    let bench = Bench::new();
    for name in ["run.log", "two.log", "kept.log", "new.txt"] {
        std::fs::write(bench.work.join(name), OLD).unwrap();
    }
    std::fs::write(bench.work.join("empty.txt"), "").unwrap();
    std::fs::write(bench.work.join(".gitignore"), "*.log\n").unwrap();
    let git = |words: &[&str]| {
        let done = std::process::Command::new("git")
            .args(words)
            .current_dir(&bench.work)
            .env("GIT_CONFIG_GLOBAL", bench.home.join("none"))
            .status();
        assert!(done.unwrap().success(), "{words:?}");
    };
    git(&["init", "--quiet"]);
    git(&["add", "--force", "kept.log", "notes.txt"]);
    bench
}

fn saved(file: &str) -> String {
    format!("python3 calc.py > {file}; echo done")
}

#[test]
fn a_save_over_disposable_content_runs_in_the_sandbox() {
    let _host = answering(true);
    let bench = repository();
    for command in [
        saved("run.log"),
        saved("empty.txt"),
        saved("fresh.txt"),
        "mkdir -p out && python3 calc.py > run.log 2>&1; tail -5 run.log".to_owned(),
        "python3 calc.py > run.log && cat run.log".to_owned(),
    ] {
        let verdict = bench.weigh("claude-code", true, &command);
        assert!(bench.sandboxed(&command), "{command}: {verdict:?}");
    }
}

#[test]
fn a_save_over_work_keeps_its_review() {
    let _host = answering(true);
    let bench = repository();
    for command in [
        saved("notes.txt"),
        // Not added yet, so Git holds no copy of it.
        saved("new.txt"),
        // Ignored by name, tracked all the same.
        saved("kept.log"),
        saved("KEPT.log"),
        // One question to Git is asked for a list.
        "python3 calc.py > run.log; python3 other.py > two.log; echo done".to_owned(),
        // A copy put there first hides what the save takes.
        "cp notes.txt two.txt && python3 calc.py > two.txt; echo done".to_owned(),
    ] {
        for on in [true, false] {
            let verdict = bench.weigh("claude-code", on, &command);
            assert!(asks(&verdict), "{on} {command}: {verdict:?}");
        }
    }
}

/// Saving over one name of a file empties it under the other as well.
#[test]
fn a_file_with_a_second_name_keeps_its_review() {
    let _host = answering(true);
    let bench = repository();
    assert!(bench.sandboxed(&saved("run.log")));
    std::fs::hard_link(bench.work.join("run.log"), bench.work.join("second.txt")).unwrap();
    let verdict = bench.weigh("claude-code", true, &saved("run.log"));
    assert!(asks(&verdict), "{verdict:?}");
}

/// Only the whole-list sandbox reads `mkdir` and `$?`, and only it asks about
/// the file again before it starts. The other route steps the live project, and
/// a list it reads itself keeps that route with the switch on or off.
#[test]
fn a_saved_list_runs_whole_in_the_sandbox_or_not_at_all() {
    let _host = answering(true);
    let bench = repository();
    assert!(bench.sandboxed(&saved("run.log")));
    let off = bench.weigh("claude-code", false, &saved("run.log"));
    assert_eq!(off.0, "sandbox-required", "{off:?}");
    for command in [
        "mkdir -p out && python3 calc.py > out/run.log",
        "python3 calc.py > run.log; echo \"rc $?\"",
    ] {
        let off = bench.weigh("claude-code", false, command);
        assert!(asks(&off), "{command}: {off:?}");
        let result = bench.judge("claude-code", true, command);
        assert_eq!(result.minimum_action, "sandbox-required", "{command}");
        let profile = contained_execution_profile(&result.reason_code).unwrap();
        let receipt = json!({
            "decision": result.decision,
            "policy_action": result.policy_action,
            "reason_code": result.reason_code,
            "reason": result.reason,
            "required_execution_profile": profile,
            "command_binding_digest": "0".repeat(64),
        });
        let receipt = receipt.as_object().unwrap().clone();
        assert_eq!(workspace_chain(&receipt), Some("boxed"), "{command}");
    }
}

/// A checkout inside the project may ignore a file the project tracks.
#[test]
fn a_file_the_project_tracks_in_an_inner_checkout_keeps_its_review() {
    let _host = answering(true);
    let bench = repository();
    let inner = bench.work.join("there");
    std::fs::write(inner.join("run.log"), OLD).unwrap();
    assert!(bench.sandboxed(&saved("there/run.log")));
    std::fs::write(inner.join(".gitignore"), "run.log\n").unwrap();
    let git = |words: &[&str], folder: &std::path::Path| {
        let done = std::process::Command::new("git")
            .args(words)
            .current_dir(folder)
            .env("GIT_CONFIG_GLOBAL", bench.home.join("none"))
            .status();
        assert!(done.unwrap().success(), "{words:?}");
    };
    git(&["add", "--force", "there/run.log"], &bench.work);
    git(&["init", "--quiet"], &inner);
    let verdict = bench.weigh("claude-code", true, &saved("there/run.log"));
    assert!(asks(&verdict), "{verdict:?}");
}

/// The screens read the name from the folder the list starts in, so the rule
/// for saved lists takes no such list. One the older route reads is unchanged.
#[test]
fn a_save_after_a_cd_keeps_its_review() {
    let _host = answering(true);
    let bench = repository();
    std::fs::write(bench.work.join("there/calc.py"), "print(1)\n").unwrap();
    for command in [
        "cd there && python3 calc.py > fresh.txt; echo \"rc $?\"",
        "cd there && mkdir -p out && python3 calc.py > out/run.log",
        "mkdir -p out && cd there && python3 calc.py > fresh.txt",
    ] {
        let verdict = bench.weigh("claude-code", true, command);
        assert!(asks(&verdict), "{command}: {verdict:?}");
    }
    for on in [true, false] {
        let command = "cd there && python3 calc.py > fresh.txt; echo done";
        let verdict = bench.weigh("claude-code", on, command);
        assert_eq!(verdict.0, "sandbox-required", "{on}: {verdict:?}");
    }
}
