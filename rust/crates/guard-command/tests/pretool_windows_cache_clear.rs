#![cfg(windows)]

//! Clearing regenerated Python caches before a test run, in the Windows
//! workspace sandbox: `rm -rf .pytest_cache && pytest ... | tail`, and `find`
//! walks that delete bytecode or cache directories.

mod windows_chains;

use std::path::PathBuf;
use windows_chains::*;

/// A repository with a virtual environment, tests, source Git tracks no
/// ignore rule for, and the caches Python and pytest write.
fn workspace() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let (fixture, home, work, _other) = project();
    touch(&work.join(".gitignore"));
    std::fs::write(work.join(".gitignore"), "__pycache__/\n*.pyc\n").unwrap();
    touch(&work.join(".venv/pyvenv.cfg"));
    touch(&work.join(".venv/bin/pytest"));
    touch(&work.join("tests/test_one.py"));
    touch(&work.join("src/app.py"));
    touch(&work.join("src/__pycache__/app.cpython-312.pyc"));
    touch(&work.join("tests/__pycache__/test_one.cpython-312.pyc"));
    touch(&work.join("stale.pyc"));
    touch(&work.join(".pytest_cache/v/cache/lastfailed"));
    // pytest writes its own ignore file inside the cache.
    std::fs::write(work.join(".pytest_cache/.gitignore"), "*\n").unwrap();
    (fixture, home, work)
}

#[test]
fn clearing_python_caches_before_the_tests_is_contained() {
    let (_fixture, home, work) = workspace();
    let mut asked = Vec::new();
    for command in [
        "rm -rf .pytest_cache && .venv/bin/pytest -q 2>&1 | tail -20",
        "find .pytest_cache -type f -delete; .venv/bin/pytest -q 2>&1 | tail -20",
        "find . -name '*.pyc' -delete",
        "find . -type d -name __pycache__ -exec rm -rf {} +",
        "find . -type d -name __pycache__ -exec rm -rf {} \\;",
        "find . -name '*.pyc' -delete; .venv/bin/pytest -q 2>&1 | head -30",
    ] {
        for harness in ["codex", "claude-code", "omp"] {
            // A removal asks Git what it tracks, on a short clock the first
            // start of Git on a cold machine can outlast; that only asks.
            let mut verdict = weighed_in_session(&home, &work, harness, command);
            for _ in 0..5 {
                if contained(&verdict) || verdict.0 != "review" {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
                verdict = weighed_in_session(&home, &work, harness, command);
            }
            if !contained(&verdict) {
                asked.push(format!("{harness}: {command}: {verdict:?}"));
            }
        }
    }
    assert!(asked.is_empty(), "{asked:#?}");
}

#[test]
fn a_bounded_filter_is_the_only_pytest_output_step_that_is_read() {
    let (_fixture, home, work) = workspace();
    // The runner writes the log itself, to a plain file of the project. The
    // same run into a file Git or a later command would execute keeps its
    // review, as does one outside the project.
    let verdict = weighed_in_session(&home, &work, "omp", ".venv/bin/pytest -q > results.txt");
    assert!(contained(&verdict), "{verdict:?}");
    for command in [
        ".venv/bin/pytest -q > .git/hooks/post-commit",
        ".venv/bin/pytest -q > ../results.txt",
        ".venv/bin/pytest -q | sort",
        ".venv/bin/pytest -q 2>&1 | tail -20 > results.txt",
        "rm -rf .pytest_cache && .venv/bin/pytest -q | grep passed",
    ] {
        let verdict = weighed_in_session(&home, &work, "omp", command);
        assert!(!contained(&verdict), "{command}: {verdict:?}");
    }
}

#[test]
fn removals_that_lose_work_or_reach_further_keep_their_review() {
    let (_fixture, home, work) = workspace();
    for command in [
        // Source Git does not ignore.
        "rm -rf src && .venv/bin/pytest -q 2>&1 | tail -20",
        "rm -rf tests && .venv/bin/pytest -q 2>&1 | tail -20",
        // The workspace itself, or past it.
        "rm -rf .. && .venv/bin/pytest -q 2>&1 | tail -20",
        "rm -rf . && .venv/bin/pytest -q 2>&1 | tail -20",
        "find . -delete",
        "find . -type f -delete; .venv/bin/pytest -q 2>&1 | tail -20",
        "find . -name '*.py' -delete",
        "find tests -type f -delete",
        "find .. -name '*.pyc' -delete",
        "find . -name '*.pyc' -exec sh -c 'rm {}' ';'",
        // Git's directory.
        "find .git -name '*.pyc' -delete",
        "find . -type d -name .git -exec rm -rf {} +",
    ] {
        for harness in ["codex", "claude-code", "omp"] {
            let verdict = weighed_in_session(&home, &work, harness, command);
            assert!(!contained(&verdict), "{harness}: {command}: {verdict:?}");
        }
    }
}

#[test]
fn a_walk_that_would_take_a_nested_repository_keeps_its_review() {
    let (_fixture, home, work) = workspace();
    touch(&work.join("src/__pycache__/vendored/.git/HEAD"));
    for command in [
        "find . -type d -name __pycache__ -exec rm -rf {} +",
        "rm -rf src/__pycache__ && .venv/bin/pytest -q 2>&1 | tail -20",
    ] {
        let verdict = weighed_in_session(&home, &work, "omp", command);
        assert!(!contained(&verdict), "{command}: {verdict:?}");
    }
}
