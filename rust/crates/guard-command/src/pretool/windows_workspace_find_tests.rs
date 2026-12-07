use super::super::{split, Action, Chain};
use std::fs;
use std::path::{Path, PathBuf};

struct Fixture {
    _temp: tempfile::TempDir,
    home: PathBuf,
    app: PathBuf,
}

fn touch(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, "x").unwrap();
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().canonicalize().unwrap().join("home");
    let app = home.join("app");
    touch(&app.join("package.json"));
    fs::create_dir_all(app.join(".git")).unwrap();
    touch(&app.join(".git/hooks/stale.pyc"));
    touch(&app.join("top.pyc"));
    touch(&app.join("keep.py"));
    touch(&app.join("pkg/__pycache__/mod.cpython-312.pyc"));
    touch(&app.join("pkg/mod.py"));
    touch(&app.join("pkg/old.pyc"));
    touch(&app.join("__pycache__/top.cpython-312.pyc"));
    touch(&app.join(".pytest_cache/v/cache/lastfailed"));
    touch(&app.join(".pytest_cache/README.md"));
    touch(&app.join(".venv/pyvenv.cfg"));
    touch(&app.join(".venv/bin/pytest"));
    touch(&app.join("tests/test_one.py"));
    Fixture {
        _temp: temp,
        home,
        app,
    }
}

fn chain(fixture: &Fixture, command: &str) -> Option<Chain> {
    split(command, &fixture.app, fixture.home.to_str())
}

fn removal(chain: &Chain, index: usize) -> (&Vec<PathBuf>, bool, bool) {
    match &chain.steps[index].action {
        Action::Remove {
            paths,
            recursive,
            force,
        } => (paths, *recursive, *force),
        other => panic!("expected a removal, got {other:?}"),
    }
}

#[test]
fn find_delete_of_python_bytecode_is_the_files_it_reaches() {
    let f = fixture();
    let plan = chain(&f, "find . -name '*.pyc' -delete").expect("a bytecode walk is read");
    let (paths, recursive, force) = removal(&plan, 0);
    assert_eq!(
        *paths,
        [
            f.app.join("__pycache__/top.cpython-312.pyc"),
            f.app.join("pkg/__pycache__/mod.cpython-312.pyc"),
            f.app.join("pkg/old.pyc"),
            f.app.join("top.pyc"),
        ]
    );
    assert!(!recursive && !force);
    // Git's directory is never entered: its copy of a name is not planned.
    assert!(!paths
        .iter()
        .any(|path| path.starts_with(f.app.join(".git"))));
}

#[test]
fn find_exec_rm_of_cache_directories_is_one_recursive_removal() {
    let f = fixture();
    let plan = chain(&f, "find . -type d -name __pycache__ -exec rm -rf {} +")
        .expect("a cache directory walk is read");
    let (paths, recursive, force) = removal(&plan, 0);
    assert_eq!(
        *paths,
        [f.app.join("__pycache__"), f.app.join("pkg/__pycache__")]
    );
    assert!(recursive && force);
}

#[test]
fn find_delete_inside_a_cache_directory_removes_its_files() {
    let f = fixture();
    let plan = chain(
        &f,
        "find .pytest_cache -type f -delete; .venv/bin/pytest -q 2>&1 | tail -20",
    )
    .expect("a cache walk before the tests is read");
    let (paths, recursive, force) = removal(&plan, 0);
    assert_eq!(
        *paths,
        [
            f.app.join(".pytest_cache/README.md"),
            f.app.join(".pytest_cache/v/cache/lastfailed"),
        ]
    );
    assert!(!recursive && !force);
    assert!(matches!(&plan.steps[1].action, Action::Run(_)));
}

#[test]
fn a_cache_directory_removed_before_the_tests_is_read() {
    let f = fixture();
    let plan = chain(
        &f,
        "rm -rf .pytest_cache && .venv/bin/pytest -q 2>&1 | tail -20",
    )
    .expect("a cache removal before the tests is read");
    let (paths, recursive, _) = removal(&plan, 0);
    assert_eq!(*paths, [f.app.join(".pytest_cache")]);
    assert!(recursive);
}

#[test]
fn find_of_a_cache_directory_that_is_not_there_reports_what_find_does() {
    let f = fixture();
    fs::remove_dir_all(f.app.join(".pytest_cache")).unwrap();
    let plan = chain(
        &f,
        "find .pytest_cache -type f -delete; .venv/bin/pytest -q 2>&1 | tail -20",
    )
    .expect("a missing start path is read");
    assert!(matches!(
        &plan.steps[0].action,
        Action::Fail { status: 1, text } if text.contains(".pytest_cache")
    ));
    // Nothing matched: `find` prints nothing and succeeds.
    fs::create_dir_all(f.app.join("empty")).unwrap();
    let plan = chain(&f, "find empty -name '*.pyc' -delete").expect("an empty walk is read");
    assert!(matches!(&plan.steps[0].action, Action::Print { text } if text.is_empty()));
}

#[test]
fn find_removal_keeps_its_review_for_every_walk_that_reaches_further() {
    let f = fixture();
    for command in [
        // No regenerated name bounds the walk.
        "find . -delete",
        "find . -name '*.py' -delete",
        "find . -type f -delete",
        "find tests -type f -delete",
        "find . -name '*' -delete",
        // Outside the workspace, or an absolute or parent start path.
        "find .. -name '*.pyc' -delete",
        "find ../app -name '*.pyc' -delete",
        "find /tmp -name '*.pyc' -delete",
        "find C:/ -name '*.pyc' -delete",
        "find . .. -name '*.pyc' -delete",
        // Git's directory.
        "find .git -name '*.pyc' -delete",
        "find .git/hooks -name '*.pyc' -delete",
        // A program other than rm, other tests, other actions.
        "find . -name '*.pyc' -exec sh -c 'x' {} +",
        "find . -name '*.pyc' -exec rm -rf / {} +",
        "find . -name '*.pyc' -delete -print",
        "find . -name '*.pyc' -o -name keep.py -delete",
        "find . -name '*.pyc' -delete | cat",
        "find . -name '*.pyc' -delete > out.txt",
        "find . -name '*.p*' -delete",
        "find . -name *.pyc -delete",
        // A directory `rm` without `-r` cannot remove.
        "find . -type d -name __pycache__ -exec rm {} +",
        // A pattern the walk does not read.
        "find . -iname '*.pyc' -delete",
    ] {
        assert!(chain(&f, command).is_none(), "{command}");
    }
}

#[test]
fn find_removal_keeps_its_review_after_a_step_that_changes_the_root() {
    let f = fixture();
    for command in [
        "rm -rf build && find . -name '*.pyc' -delete",
        "rm -f top.pyc; find . -name '*.pyc' -delete",
    ] {
        assert!(chain(&f, command).is_none(), "{command}");
    }
    // A step that only prints leaves the root as it is.
    assert!(chain(&f, "echo clearing; find . -name '*.pyc' -delete").is_some());
}

#[test]
fn find_delete_never_removes_a_directory_it_cannot_empty() {
    let f = fixture();
    // `-delete` leaves a directory that still holds an entry the tests did
    // not accept, so a plan that removes it whole would take more.
    touch(&f.app.join("odd.pyc/inner.txt"));
    assert!(chain(&f, "find . -name '*.pyc' -delete").is_none());
}

#[test]
fn a_recursive_walk_never_takes_a_nested_repository() {
    let f = fixture();
    touch(&f.app.join("pkg/__pycache__/vendored/.git/HEAD"));
    assert!(chain(&f, "find . -type d -name __pycache__ -exec rm -rf {} +").is_none());
    assert!(chain(&f, "find pkg/__pycache__ -exec rm -rf {} +").is_none());
    // A walk that removes only files is still read: Git's directory is
    // skipped, never entered or removed.
    let plan = chain(&f, "find pkg -name '*.pyc' -delete").expect("files only");
    let (paths, _, _) = removal(&plan, 0);
    assert!(!paths
        .iter()
        .any(|path| path.to_string_lossy().contains(".git")));
}

#[cfg(unix)]
#[test]
fn find_removal_never_follows_or_removes_a_link() {
    let f = fixture();
    let outside = f.home.join("outside");
    touch(&outside.join("kept.pyc"));
    // A link the walk would remove, one inside a tree it would remove, and a
    // start path that is a link.
    std::os::unix::fs::symlink(&outside, f.app.join("away.pyc")).unwrap();
    assert!(chain(&f, "find . -name '*.pyc' -delete").is_none());
    fs::remove_file(f.app.join("away.pyc")).unwrap();
    std::os::unix::fs::symlink(&outside, f.app.join("pkg/__pycache__/linked")).unwrap();
    assert!(chain(&f, "find . -type d -name __pycache__ -exec rm -rf {} +").is_none());
    fs::remove_file(f.app.join("pkg/__pycache__/linked")).unwrap();
    std::os::unix::fs::symlink(&outside, f.app.join("link")).unwrap();
    assert!(chain(&f, "find link -name '*.pyc' -delete").is_none());
    // A link the tests do not accept is neither followed nor removed.
    let plan = chain(&f, "find . -name '*.pyc' -delete").expect("a link is stepped over");
    let (paths, _, _) = removal(&plan, 0);
    assert!(!paths.iter().any(|path| path.starts_with(&outside)));
    assert!(paths.iter().all(|path| path.starts_with(&f.app)));
}

#[test]
fn a_walk_after_a_python_step_is_not_read_from_the_workspace_before_it() {
    let f = fixture();
    // The program may write bytecode the walk, read before it runs, misses.
    for tail in [
        "find . -name '*.pyc' -delete",
        "find . -name __pycache__ -type d -prune -exec rm -rf {} +",
    ] {
        let command = format!("python3 - <<'PY'\nimport compileall\nPY\n{tail}");
        assert!(chain(&f, &command).is_none(), "{tail}");
    }
    // The same walk on its own, and the program before an exact list, still
    // read: the refusal above is the walk's place, not the program.
    assert!(chain(&f, "find . -name '*.pyc' -delete").is_some());
    assert!(chain(&f, "python3 - <<'PY'\nimport compileall\nPY\necho done").is_some());
}
