#![cfg(windows)]

//! What a saved output may replace in a real repository. The sandbox carries
//! its copy back over a file only when losing the old content is fine: there
//! was none, or Git ignores the file and holds nothing of it.

use crate::pretool_windows_contained_entry_saved_lists::{asks, Bench};
use guard_command::pretool::windows_container::answering;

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
