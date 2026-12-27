#![cfg(windows)]

//! A plain Python script's read-only route must not be replaced with the
//! workspace-write route just to save its output to a log. The historical
//! longer workspace chain retains its former classification.

use crate::windows_chains::*;
use guard_command::pretool::windows_container::answering;
use std::path::Path;

const HARNESSES: [&str; 3] = ["codex", "claude-code", "omp"];

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn a_python_run_saved_to_a_log_keeps_its_readonly_floor() {
    let _host = answering(true);
    let (_fixture, home, work, _other) = project();
    write(&work.join("calc.py"), "print(sum(range(10)))\n");
    write(&work.join("tools/calc.py"), "print(sum(range(10)))\n");
    for command in [
        "python3 calc.py > run.log",
        "python3 calc.py > run.log 2>&1",
        "python calc.py > run.log 2>/dev/null",
        "python3 tools/calc.py > tools/run.log",
    ] {
        for harness in HARNESSES {
            let (action, reason) = weighed(&home, &work, harness, command);
            assert!(
                matches!(action.as_str(), "review" | "require-reapproval" | "block"),
                "{harness}: {command}: {action} {reason}"
            );
        }
    }
    // The longer form was taken before the single-run route was added.
    let command = "python3 calc.py > run.log 2>&1; tail -5 run.log";
    for harness in HARNESSES {
        let verdict = weighed(&home, &work, harness, command);
        assert!(contained(&verdict), "{harness}: {command}: {verdict:?}");
    }
}

#[test]
fn a_python_run_saved_elsewhere_or_held_without_a_log_keeps_its_review() {
    let _host = answering(true);
    let (_fixture, home, work, _other) = project();
    let outside = home.join("outside.log");
    touch(&outside);
    let outside = outside.to_str().unwrap().replace('\\', "/");
    write(&work.join("calc.py"), "print(sum(range(10)))\n");
    write(
        &work.join("key.py"),
        "import pathlib\nprint((pathlib.Path.home() / '.ssh/id_rsa').read_text())\n",
    );
    write(
        &work.join("fetch.py"),
        "import urllib.request\nprint(urllib.request.urlopen('https://example.invalid').read())\n",
    );
    for command in [
        "python3 calc.py > ../run.log".to_owned(),
        format!("python3 calc.py > \"{outside}\""),
        "python3 calc.py > ~/run.log".to_owned(),
        "python3 calc.py > $HOME/run.log".to_owned(),
        "python3 calc.py > .git/hooks/pre-commit".to_owned(),
        "python3 calc.py > .vscode/tasks.json".to_owned(),
        "python3 calc.py > .env".to_owned(),
        "python3 calc.py > calc.py".to_owned(),
        "python3 calc.py >> run.log".to_owned(),
        "python3 calc.py > run.log 2> err.log".to_owned(),
        // Held without the log, and with it.
        "python3 key.py".to_owned(),
        "python3 key.py > run.log".to_owned(),
        "python3 fetch.py".to_owned(),
        "python3 fetch.py > run.log".to_owned(),
        "python3 missing.py > run.log".to_owned(),
    ] {
        for harness in HARNESSES {
            let (action, reason) = weighed(&home, &work, harness, &command);
            assert!(
                !["allow", "warn", "sandbox-required"].contains(&action.as_str()),
                "{harness}: {command}: {action} {reason}"
            );
        }
    }
}

/// A harness with no command that starts the sandbox has nothing to run the
/// list, so the save keeps its review there.
#[test]
fn a_harness_without_a_sink_keeps_the_review_of_a_saved_python_run() {
    let _host = answering(true);
    let (_fixture, home, work, _other) = project();
    write(&work.join("calc.py"), "print(sum(range(10)))\n");
    let (action, reason) = weighed(&home, &work, "zcode", "python3 calc.py > run.log");
    assert!(
        !["allow", "warn", "sandbox-required"].contains(&action.as_str()),
        "{action} {reason}"
    );
}

/// On its own, because making a link can need a privilege a machine lacks.
#[test]
fn a_python_run_saved_through_a_link_keeps_its_review() {
    let _host = answering(true);
    let (_fixture, home, work, _other) = project();
    let outside = home.join("outside.log");
    touch(&outside);
    std::os::windows::fs::symlink_file(&outside, work.join("away.log")).unwrap();
    write(&work.join("calc.py"), "print(sum(range(10)))\n");
    for harness in HARNESSES {
        let verdict = weighed(&home, &work, harness, "python3 calc.py > away.log");
        assert_eq!(verdict.0, "review", "{harness}: {verdict:?}");
    }
}
