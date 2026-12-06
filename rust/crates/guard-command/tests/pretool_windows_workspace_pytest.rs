#![cfg(windows)]

//! A virtual environment's pytest run with a workspace `PYTHONPATH` in front
//! of it runs in the Windows workspace sandbox; any other import path keeps
//! its review.

mod windows_chains;

use windows_chains::*;

/// A project with a virtual environment of its own and a `src` folder.
fn project_with_environment() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let (fixture, home, work, _other) = project();
    touch(&work.join(".venv/pyvenv.cfg"));
    touch(&work.join(".venv/bin/pytest"));
    touch(&work.join("src/pkg/__init__.py"));
    touch(&work.join("tests/test_one.py"));
    (fixture, home, work)
}

/// A workspace-relative `PYTHONPATH` in front of the environment's pytest only
/// adds a place the contained run imports from, so it runs in the sandbox as
/// the same command without it does.
#[test]
fn a_venv_pytest_run_with_a_workspace_pythonpath_is_contained() {
    let (_fixture, home, work) = project_with_environment();
    for harness in ["codex", "claude-code", "omp"] {
        for command in [
            ".venv/bin/pytest -q",
            "PYTHONPATH=. .venv/bin/pytest -q",
            "PYTHONPATH=src .venv/bin/pytest -q tests",
            "PYTHONPATH=./src .venv/bin/pytest -q",
        ] {
            let verdict = weighed(&home, &work, harness, command);
            assert!(contained(&verdict), "{harness}: {command}: {verdict:?}");
        }
    }
}

#[test]
fn a_venv_pytest_run_with_any_other_import_path_keeps_its_review() {
    let (_fixture, home, work) = project_with_environment();
    let outside = home
        .join("other-project")
        .to_str()
        .unwrap()
        .replace('\\', "/");
    for command in [
        format!("PYTHONPATH={outside} .venv/bin/pytest -q"),
        format!("PYTHONPATH=src:{outside} .venv/bin/pytest -q"),
        "PYTHONPATH=C:/Windows .venv/bin/pytest -q".to_owned(),
        "PYTHONPATH=.. .venv/bin/pytest -q".to_owned(),
        "PYTHONPATH=../other-project .venv/bin/pytest -q".to_owned(),
        "PYTHONPATH=.venv/lib/site-packages .venv/bin/pytest -q".to_owned(),
        "PYTHONPATH=src PYTHONPATH=. .venv/bin/pytest -q".to_owned(),
        "PYTHONPATH=src FOO=1 .venv/bin/pytest -q".to_owned(),
        "PYTHONHOME=src .venv/bin/pytest -q".to_owned(),
    ] {
        for harness in ["codex", "omp"] {
            let verdict = weighed(&home, &work, harness, &command);
            assert!(!contained(&verdict), "{harness}: {command}: {verdict:?}");
            assert_ne!(verdict.0, "allow", "{harness}: {command}: {verdict:?}");
        }
    }
}
