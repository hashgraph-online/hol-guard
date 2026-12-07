#![cfg(windows)]

//! Git reads, find-exec readers and brace groups beside a run the Windows
//! workspace sandbox contains. Split from `pretool_windows_workspace_chains`.

mod windows_chains;

use std::path::PathBuf;
use windows_chains::*;

#[test]
fn a_read_only_git_step_runs_outside_the_sandbox_beside_the_contained_run() {
    let (_fixture, home, work, other) = project();
    let other = other.to_str().unwrap().replace('\\', "/");
    let run = "node node_modules/jest/bin/jest.js 2>&1 | grep -E \"jest-cli\"";
    for harness in ["codex", "claude-code", "omp"] {
        let verdict = weighed(
            &home,
            &work,
            harness,
            &format!("cd '{other}' && git status --short && {run}"),
        );
        assert!(contained(&verdict), "{harness}: {verdict:?}");
    }
    // A Git step Guard does not allow on its own keeps the whole list in review.
    for step in [
        "git push",
        "git push origin main",
        "git -c core.pager=x log",
    ] {
        let verdict = weighed(
            &home,
            &work,
            "omp",
            &format!("cd '{other}' && {step} && {run}"),
        );
        assert!(!contained(&verdict), "{step}: {verdict:?}");
    }
}

#[test]
fn a_git_read_after_a_contained_step_runs_outside_the_sandbox_beside_it() {
    // A step before a Git read could change Git's configuration on its own
    // machine, so a Git read after one is reviewed. The sandboxed step runs on
    // a copy that withholds `.git`, and the sink judges the Git step again
    // right before it runs, so the read keeps its own proof here.
    let (_fixture, home, work, other) = project();
    let other = other.to_str().unwrap().replace('\\', "/");
    let run = "node node_modules/jest/bin/jest.js 2>&1 | grep -E \"jest-cli\"";
    for harness in ["codex", "claude-code", "omp"] {
        for command in [
            format!("cd '{other}' && {run} && git status --short"),
            format!("cd '{other}' && {run}; git status --short"),
            "node node_modules/jest/bin/jest.js && git status --short".to_owned(),
        ] {
            let verdict = weighed(&home, &work, harness, &command);
            assert!(contained(&verdict), "{harness}: {command}: {verdict:?}");
        }
    }
    // A Git step Guard does not allow on its own still keeps the list in
    // review, wherever it sits.
    for step in [
        "git push",
        "git -c core.pager=x log",
        "git -c diff.external=x diff",
    ] {
        for command in [
            format!("cd '{other}' && {run} && {step}"),
            format!("node node_modules/jest/bin/jest.js; {step}"),
        ] {
            let verdict = weighed(&home, &work, "omp", &command);
            assert!(!contained(&verdict), "{command}: {verdict:?}");
        }
    }
}

/// `find -exec` with a reader on each name it found runs in the copy. The
/// bare `{}` it names the file with expands to nothing, so the command reads
/// exactly; a program other than a reader keeps its review.
#[test]
fn find_exec_with_a_reader_is_contained() {
    let (_fixture, home, work, _other) = project();
    std::fs::create_dir_all(work.join("src")).unwrap();
    std::fs::write(work.join("src").join("a.txt"), "foo.bar\n").unwrap();
    for command in [
        r"find . -maxdepth 1 -type d -exec basename {} \;",
        "find . -maxdepth 1 -type d -exec basename {} ';'",
        r"find src -exec echo sh {} \;",
        r"find src -type f -exec grep -l 'foo\.bar' {} +",
    ] {
        let verdict = weighed(&home, &work, "omp", command);
        assert!(contained(&verdict), "{command}: {verdict:?}");
    }
    for command in [
        r"find src -exec rm {} \;",
        r"find src -exec sh -c 'cat {}' \;",
        r"find src -exec basename {a,b} \;",
        r"find .. -exec basename {} \;",
    ] {
        let verdict = weighed(&home, &work, "omp", command);
        assert!(!contained(&verdict), "{command}: {verdict:?}");
    }
}

/// A repository with no manifest at its root, only a `dashboard` project,
/// whose root holds a `node_modules` folder and a virtual environment with
/// its own pytest launcher.
fn manifestless_project() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let (fixture, home, _work, _other) = project();
    let root = home.join("feature");
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&root)
        .status()
        .unwrap()
        .success());
    touch(&root.join("dashboard/package.json"));
    std::fs::create_dir_all(root.join("node_modules")).unwrap();
    touch(&root.join(".venv/pyvenv.cfg"));
    touch(&root.join(".venv/bin/pytest"));
    touch(&root.join("tests/test_one.py"));
    (fixture, home, root)
}

/// `npm run <script>` where npm's prefix holds no manifest fails before it
/// starts anything, so the list beside it runs; the pytest launcher of the
/// workspace's own environment runs in the read-only pytest profile.
#[test]
fn a_brace_group_of_a_manifestless_npm_run_and_a_venv_pytest_is_contained() {
    let (_fixture, home, root) = manifestless_project();
    for command in [
        "{ npm run build; .venv/bin/pytest -q; }",
        "npm run build; .venv/bin/pytest -q",
        "{ npm run build; .venv/bin/pytest -q tests; }",
    ] {
        for harness in ["codex", "claude-code", "omp"] {
            let verdict = weighed(&home, &root, harness, command);
            assert!(contained(&verdict), "{harness}: {command}: {verdict:?}");
        }
    }
}

#[test]
fn a_brace_group_npm_or_pytest_step_npm_would_read_otherwise_keeps_its_review() {
    let (_fixture, home, root) = manifestless_project();
    let command = "{ npm run build; .venv/bin/pytest -q; }";
    // A pytest step whose output goes to a file or through a pipe other than
    // a bounded `head` or `tail`, or a launcher outside a virtual environment,
    // is not read.
    for other in [
        "{ npm run build; .venv/bin/pytest -q > results.txt; }",
        "{ npm run build; .venv/bin/pytest -q | sort; }",
        "{ npm run build; tools/pytest -q; }",
        "{ npm run build --if-present; .venv/bin/pytest -q; }",
        "{ npm run build && npm publish; }",
    ] {
        touch(&root.join("tools/pytest"));
        let verdict = weighed(&home, &root, "omp", other);
        assert!(!contained(&verdict), "{other}: {verdict:?}");
    }
    // An `.npmrc` could move npm's prefix.
    touch(&root.join(".npmrc"));
    let verdict = weighed(&home, &root, "omp", command);
    assert!(!contained(&verdict), ".npmrc: {verdict:?}");
    std::fs::remove_file(root.join(".npmrc")).unwrap();
    // A manifest at the prefix gives npm a script to run.
    touch(&root.join("package.json"));
    let verdict = weighed(&home, &root, "omp", command);
    assert!(!contained(&verdict), "manifest: {verdict:?}");
    std::fs::remove_file(root.join("package.json")).unwrap();
    // A launcher folder without `pyvenv.cfg` is no virtual environment.
    std::fs::remove_file(root.join(".venv/pyvenv.cfg")).unwrap();
    let verdict = weighed(&home, &root, "omp", command);
    assert!(!contained(&verdict), "no pyvenv.cfg: {verdict:?}");
}
