//! A list behind an activated environment is planned as the hook judged it.
use super::{admitted, Admitted};
use crate::pretool::windows_workspace::{split_with_hosts, Action, Program};
use std::fs;
use std::path::{Path, PathBuf};

const SETTINGS: &str = "export VIRTUAL_ENV\n_OLD_VIRTUAL_PATH=\"$PATH\"\n\
                        PATH=\"$VIRTUAL_ENV/bin:$PATH\"\nexport PATH\n";

/// A project with an environment whose `activate` ends with `extra`.
fn project(extra: &str) -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap().join("app");
    let environment = root.join(".venv");
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(environment.join("bin")).unwrap();
    fs::write(
        environment.join("pyvenv.cfg"),
        "home = /usr/bin\nversion = 3.12.0\n",
    )
    .unwrap();
    fs::write(environment.join("bin/pytest"), "#!/bin/sh\nexit 0\n").unwrap();
    fs::write(
        environment.join("bin/activate"),
        format!("VIRTUAL_ENV='{}'\n{SETTINGS}{extra}", environment.display()),
    )
    .unwrap();
    (temp, root)
}

fn read(command: &str, root: &Path, boxed: bool) -> Option<Admitted> {
    admitted(command, root, root.parent()?.to_str(), boxed)
}

#[test]
fn an_activated_test_run_is_planned_as_the_run_the_hook_judged() {
    let (_temp, root) = project("");
    let home = root.parent().unwrap().to_str();
    let command = "source .venv/bin/activate && pytest -q";
    assert_eq!(split_with_hosts(command, &root, home), None);
    let written = split_with_hosts(".venv/bin/pytest -q", &root, home).unwrap();
    assert!(
        matches!(
            &written.steps[..],
            [step] if matches!(
                &step.action,
                Action::Run(run) if matches!(run.program, Program::Pytest { .. })
            )
        ),
        "{written:?}"
    );
    for boxed in [false, true] {
        for text in [command, ".venv/bin/pytest -q"] {
            let list = read(text, &root, boxed).unwrap();
            assert_eq!(list.chain, written, "{text}");
            // A refusal is noted under the text the next hook looks up.
            assert_eq!(list.text, ".venv/bin/pytest -q", "{text}");
        }
    }
}

#[test]
fn an_activation_the_hook_does_not_read_through_is_not_planned() {
    let (_temp, root) = project("");
    let (_other, changed) = project("rm -rf kept-records\n");
    for boxed in [false, true] {
        for command in [
            "source .venv/bin/activate; pytest -q",
            "source .venv/bin/activate && curl https://example.com",
            "source .venv/bin/activate && rm -rf ../kept-records",
            "source missing/bin/activate && pytest -q",
        ] {
            assert_eq!(read(command, &root, boxed), None, "{command}");
        }
        // The file does more than set variables, so running only what follows
        // it would not be the command the agent asked for.
        let command = "source .venv/bin/activate && pytest -q";
        assert_eq!(read(command, &changed, boxed), None);
    }
}
