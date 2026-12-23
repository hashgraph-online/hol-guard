//! A destructive command behind a wrapper word keeps the review its plain
//! spelling keeps, with the sandbox switch off and on, and ordinary work
//! behind the same wrapper keeps the answer it had.

use crate::contained_entry::{write, Gate};
use crate::pretool::workspace_contained_tests::{controls, host, workspace, CONTAINED};
use std::path::{Path, PathBuf};

fn guard_home(name: &str, harnesses: &[&str]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("guard-started-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let harnesses = harnesses.iter().map(|name| (*name).to_owned()).collect();
    write(&root, &Gate::new(harnesses).unwrap()).unwrap();
    root
}

fn repository(name: &str) -> PathBuf {
    let ws = workspace(name, true);
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/a.txt"), "kept\n").unwrap();
    std::fs::write(ws.join("build.py"), "print(1)\n").unwrap();
    ws
}

/// Whether the command runs without a review, in the sandbox or outside it.
fn silent(command: &str, ws: &Path, home: &Path) -> bool {
    let context = crate::pretool::PathContext {
        guard_home: home.to_str(),
        ..crate::pretool::PathContext::for_session(Some("/Users/nobody"), ws.to_str(), None)
    };
    let decision = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        context,
        None,
    );
    decision.reason_code == CONTAINED || decision.minimum_action == "allow"
}

#[test]
fn a_destructive_command_behind_a_wrapper_keeps_its_review() {
    if !host() {
        return;
    }
    let ws = repository("started-held");
    let homes = [
        guard_home("started-held-off", &[]),
        guard_home("started-held-on", &["omp"]),
    ];
    let mut wrong = Vec::new();
    for command in [
        "caffeinate rm -rf .",
        "caffeinate -i rm -rf src",
        "caffeinate rm -r -- src",
        "busybox rm -rf .",
        "busybox sh -c 'rm -rf .'",
        "some-wrapper rm -rf .",
        "some-wrapper --quiet rm --recursive src",
        "some-wrapper sh -c 'rm -rf .'",
        "xcrun git reset --hard",
        "xcrun git clean -fdx",
        "caffeinate git push --force",
        "caffeinate git push origin +main",
        "caffeinate git push -d origin topic",
        "caffeinate git push --de origin topic",
        "caffeinate git push --mi origin",
        "caffeinate git push --pru origin",
        "caffeinate launchctl unload com.example.agent",
        "some-wrapper dd if=/dev/zero of=src/a.txt",
        "caffeinate find . -delete",
        "some-wrapper find . -exec rm -rf {} +",
        "some-wrapper caffeinate rm -rf .",
        "ksh -c 'cd ../.. && ls'",
        "fish -c 'cd ../..; and ls'",
        "ksh -c 'git reset --hard'",
        "ksh -o pipefail -c 'rm -rf .'",
        "fish -c 'rm -rf .'",
        "bash --rcfile /dev/null -c 'rm -rf .'",
        "caffeinate bash --rcfile /dev/null -c 'rm -rf .'",
        "caffeinate bash --init-file /dev/null -c 'rm -rf .'",
        "caffeinate bash -c -o pipefail 'rm -rf .'",
        "fish -C 'rm -rf .' -c 'ls'",
        "fish -c 'ls' --init-command 'rm -rf .'",
        "fish --init-command='rm -rf .' build.fish",
        "fish -C 'ls' -C 'rm -rf .'",
        "ls && caffeinate rm -rf .",
        "cd src && caffeinate rm -rf ..",
        // No screen reads what an editor or `wipe` is told to do.
        "vim -es -c 'wq!' src/a.txt",
        "ex -s src/a.txt < build.py",
        "printf '1,$d\\nw\\nq\\n' | ed src/a.txt",
        "emacs --batch --eval '(delete-file \"src/a.txt\")'",
        "caffeinate vim -es -c 'wq!' src/a.txt",
        "busybox vi -c 'wq!' src/a.txt",
        "sh -c 'vim -es -c wq! src/a.txt'",
        "wipe -f src/a.txt",
        // A target named for turning the machine off is refused as before.
        "make shutdown",
    ] {
        for (home, switch) in homes.iter().zip(["off", "on"]) {
            if silent(command, &ws, home) {
                wrong.push(format!("{switch}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn ordinary_work_behind_a_wrapper_still_runs_in_the_sandbox() {
    if !host() {
        return;
    }
    let ws = repository("started-quiet");
    let homes = [
        guard_home("started-quiet-off", &[]),
        guard_home("started-quiet-on", &["omp"]),
    ];
    let mut wrong = Vec::new();
    for command in [
        "caffeinate python3 build.py",
        "caffeinate -i make build",
        "caffeinate rm -rf not-there",
        "caffeinate rm src/a.txt",
        "xcrun git status",
        "xcrun git push --help",
        "busybox ls src",
        "caffeinate find src -name '*.txt'",
        "some-wrapper python3 build.py",
        "some-wrapper rm",
        "ksh -c 'ls src'",
        "ksh build.ksh -c src",
    ] {
        for (home, switch) in homes.iter().zip(["off", "on"]) {
            if !silent(command, &ws, home) {
                wrong.push(format!("{switch}: {command}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
